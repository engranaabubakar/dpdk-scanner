/* SPDX-License-Identifier: MIT
 *
 * Response-packet handler for the DPDK-based scanner.
 *
 *  - One RX worker per RX queue, each on its own lcore; RSS spreads replies
 *    over the queues.
 *  - A frame is a probe response only if it is addressed to --src-ip and
 *    acknowledges the keyed probe cookie (src/classify.h), so normal forwarded
 *    traffic is never reported.  Each open target is reported
 *    once (lock-free bitmap over the scan space).
 *  - SmartNIC packet filtering with rte_flow: replies to --src-ip go to the
 *    worker queues, everything else is dropped in hardware.
 *  - --banners: protocol-specific probes.  The handshake is
 *    completed statelessly from the cookie, a request is sent to client-first
 *    services (HTTP), the banner is classified (ssh/ftp/smtp/http/...), then
 *    the connection is reset.  Without --banners an open port is reset at once.
 *  - --gpu: frames are batched and classified on the GPU.
 *  - Results go to a file and, with --redis, to Redis; the main
 *    lcore is the only writer.
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <getopt.h>
#include <signal.h>
#include <unistd.h>
#include <arpa/inet.h>

#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_lcore.h>
#include <rte_launch.h>
#include <rte_mbuf.h>
#include <rte_ether.h>
#include <rte_ip.h>
#include <rte_tcp.h>
#include <rte_flow.h>
#include <rte_ring.h>
#include <rte_cycles.h>

#include "scan_common.h"
#include "classify.h"
#include "redis_out.h"
#ifdef SCAN_WITH_GPU
#include "../gpu/synack_scan.h"
#define GPU_BATCH 1024
#endif

#define MBUF_CACHE 256
#define BURST      32
#define RX_DESC    1024
#define TX_DESC    512
#define RESULT_RING 65536
#define MAX_BITMAP_BITS (1ULL << 34)   /* 2 GiB per bitmap */

static volatile int force_quit;
static void handle_signal(int s) { (void)s; force_quit = 1; }

struct result {
	uint32_t ip;
	uint16_t port;
	uint8_t kind;             /* SCAN_OPEN or SCAN_DATA */
	uint8_t blen;
	char service[12];
	char banner[108];
};

struct rcv_cfg {
	uint16_t port_id, nb_queues;
	int stats, banners, gpu;
	uint32_t src_ip;
	uint64_t key;
	struct scan_space space;
	uint64_t *open_bm, *svc_bm;
	struct rte_ring *results;
	struct rte_mempool *mp;
};

struct worker {
	struct rcv_cfg *c;
	uint16_t queue;
	uint64_t seen, open, closed, data, dup, dropped, gpu_batches;
} __rte_cache_aligned;

static inline int
bm_test_and_set(uint64_t *bm, uint64_t i)
{
	uint64_t bit = 1ULL << (i & 63);
	return (__atomic_fetch_or(&bm[i >> 6], bit, __ATOMIC_RELAXED) & bit) != 0;
}

/* Build and send one TCP segment back to the target of rx frame m. */
static void
send_tcp(struct worker *w, const struct rte_mbuf *rx, const struct scan_verdict *v,
	 uint8_t flags, uint32_t seq, uint32_t ack, const void *payload, uint16_t plen)
{
	struct rcv_cfg *c = w->c;
	const struct rte_ether_hdr *reth = rte_pktmbuf_mtod(rx, const struct rte_ether_hdr *);
	struct rte_mbuf *m = rte_pktmbuf_alloc(c->mp);
	struct rte_ether_hdr *eth;
	struct rte_ipv4_hdr *ip;
	struct rte_tcp_hdr *tcp;
	uint16_t len = (uint16_t)(sizeof(*eth) + sizeof(*ip) + sizeof(*tcp) + plen);

	if (!m)
		return;
	eth = rte_pktmbuf_mtod(m, struct rte_ether_hdr *);
	ip = (void *)(eth + 1);
	tcp = (void *)(ip + 1);
	m->data_len = m->pkt_len = len;

	rte_ether_addr_copy(&reth->src_addr, &eth->dst_addr);
	rte_ether_addr_copy(&reth->dst_addr, &eth->src_addr);
	eth->ether_type = rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4);

	memset(ip, 0, sizeof(*ip));
	ip->version_ihl = RTE_IPV4_VHL_DEF;
	ip->time_to_live = 64;
	ip->next_proto_id = IPPROTO_TCP;
	ip->total_length = rte_cpu_to_be_16(len - sizeof(*eth));
	ip->src_addr = rte_cpu_to_be_32(c->src_ip);
	ip->dst_addr = rte_cpu_to_be_32(v->target_ip);
	ip->hdr_checksum = rte_ipv4_cksum(ip);

	memset(tcp, 0, sizeof(*tcp));
	tcp->src_port = rte_cpu_to_be_16(v->scanner_port);
	tcp->dst_port = rte_cpu_to_be_16(v->target_port);
	tcp->sent_seq = rte_cpu_to_be_32(seq);
	tcp->recv_ack = rte_cpu_to_be_32(ack);
	tcp->data_off = (sizeof(*tcp) / 4) << 4;
	tcp->tcp_flags = flags;
	tcp->rx_win = rte_cpu_to_be_16(64240);
	if (plen)
		memcpy(tcp + 1, payload, plen);
	tcp->cksum = rte_ipv4_udptcp_cksum(ip, tcp);

	if (rte_eth_tx_burst(c->port_id, w->queue, &m, 1) == 0)
		rte_pktmbuf_free(m);
}

static void
push_result(struct worker *w, const struct result *r)
{
	if (rte_ring_mp_enqueue_elem(w->c->results, (void *)r, sizeof(*r)) != 0)
		w->dropped++;
}

/* Act on one classified frame. */
static void
handle_frame(struct worker *w, struct rte_mbuf *m, const struct scan_verdict *v)
{
	struct rcv_cfg *c = w->c;
	uint64_t idx;
	uint32_t next;   /* our next sequence number */

	if (v->kind == SCAN_NONE)
		return;
	idx = space_index(&c->space, v->target_ip, v->target_port);
	if (idx == UINT64_MAX)
		return;                     /* outside the configured scan space */
	next = probe_cookie(c->key, c->src_ip, v->target_ip, v->scanner_port,
			    v->target_port) + 1;

	switch (v->kind) {
	case SCAN_OPEN:
		if (bm_test_and_set(c->open_bm, idx)) {
			w->dup++;
		} else {
			struct result r = { .ip = v->target_ip, .port = v->target_port,
					    .kind = SCAN_OPEN };
			w->open++;
			push_result(w, &r);
		}
		if (c->banners) {
			uint16_t plen = (uint16_t)probe_request_len(v->target_port);
			send_tcp(w, m, v, RTE_TCP_ACK_FLAG | (plen ? RTE_TCP_PSH_FLAG : 0),
				 next, v->their_seq + 1, HTTP_PROBE, plen);
		} else {
			send_tcp(w, m, v, RTE_TCP_RST_FLAG, next, 0, NULL, 0);
		}
		break;
	case SCAN_CLOSED:
		w->closed++;
		break;
	case SCAN_DATA:
		if (!c->banners)
			break;
		if (bm_test_and_set(c->svc_bm, idx)) {
			w->dup++;
		} else {
			struct result r = { .ip = v->target_ip, .port = v->target_port,
					    .kind = SCAN_DATA };
			const uint8_t *b = rte_pktmbuf_mtod_offset(m, const uint8_t *,
								    v->payload_off);
			uint32_t n = v->payload_len;
			if (v->payload_off + n > rte_pktmbuf_data_len(m))
				n = rte_pktmbuf_data_len(m) - v->payload_off;
			snprintf(r.service, sizeof(r.service), "%s",
				 classify_banner(b, n, v->target_port));
			r.blen = (uint8_t)RTE_MIN(n, sizeof(r.banner));
			memcpy(r.banner, b, r.blen);
			w->data++;
			push_result(w, &r);
		}
		/* close the probe connection; their ACK is our next seq */
		send_tcp(w, m, v, RTE_TCP_RST_FLAG, v->their_ack, 0, NULL, 0);
		break;
	}
}

#ifdef SCAN_WITH_GPU
/* GPU path: hold up to GPU_BATCH frames (or 100 us), classify them on the
 * GPU in one launch, then act on the verdicts on the CPU. */
static __thread uint64_t gpu_batches;
static void
gpu_flush(struct worker *w, struct gpu_ctx *g, struct rte_mbuf **held, int *n)
{
	if (*n == 0)
		return;
	gpu_batches++;
	if (gpu_classify(g, *n, w->c->key, w->c->src_ip) != 0)
		rte_exit(EXIT_FAILURE, "rcv_handle: GPU classify failed\n");
	for (int i = 0; i < *n; i++) {
		handle_frame(w, held[i], &g->h_out[i]);
		rte_pktmbuf_free(held[i]);
	}
	*n = 0;
}
#endif

static int
rx_loop(void *arg)
{
	struct worker *w = arg;
	struct rcv_cfg *c = w->c;
	struct rte_mbuf *bufs[BURST];
#ifdef SCAN_WITH_GPU
	static __thread struct gpu_ctx g;
	static __thread struct rte_mbuf *held[GPU_BATCH];
	int nheld = 0;
	uint64_t first_tsc = 0, max_wait = rte_get_timer_hz() / 10000;
	if (c->gpu) {
		if (gpu_ctx_init(&g, GPU_BATCH, 0) != 0)
			rte_exit(EXIT_FAILURE, "rcv_handle: GPU init failed\n");
		RTE_LOG(INFO, USER1, "rcv_handle: queue %u classifies on GPU 0 "
			"(batch %d)\n", w->queue, GPU_BATCH);
	}
#endif

	while (!force_quit) {
		uint16_t n = rte_eth_rx_burst(c->port_id, w->queue, bufs, BURST);
		w->seen += n;
#ifdef SCAN_WITH_GPU
		if (c->gpu) {
			for (uint16_t i = 0; i < n; i++) {
				uint32_t len = rte_pktmbuf_data_len(bufs[i]);
				if (nheld == 0)
					first_tsc = rte_get_timer_cycles();
				memcpy(g.h_pkts + (size_t)nheld * GPU_SNAP,
				       rte_pktmbuf_mtod(bufs[i], void *),
				       RTE_MIN(len, GPU_SNAP));
				g.h_len[nheld] = len;
				held[nheld++] = bufs[i];
				if (nheld == GPU_BATCH)
					gpu_flush(w, &g, held, &nheld);
			}
			if (nheld && rte_get_timer_cycles() - first_tsc > max_wait)
				gpu_flush(w, &g, held, &nheld);
			continue;
		}
#endif
		for (uint16_t i = 0; i < n; i++) {
			struct scan_verdict v;
			scan_classify_frame(rte_pktmbuf_mtod(bufs[i], const uint8_t *),
					    rte_pktmbuf_data_len(bufs[i]), c->key,
					    c->src_ip, &v);
			handle_frame(w, bufs[i], &v);
			rte_pktmbuf_free(bufs[i]);
		}
	}
#ifdef SCAN_WITH_GPU
	if (c->gpu) {
		gpu_flush(w, &g, held, &nheld);
		gpu_ctx_free(&g);
		w->gpu_batches = gpu_batches;
	}
#endif
	return 0;
}

static int
port_init(struct rcv_cfg *c, int promisc)
{
	struct rte_eth_conf conf = {0};
	struct rte_eth_dev_info info;
	uint16_t port = c->port_id, nb_q = c->nb_queues;
	int rc;

	if (!rte_eth_dev_is_valid_port(port) || rte_eth_dev_info_get(port, &info))
		return -1;
	if (nb_q > info.max_rx_queues || nb_q > info.max_tx_queues) {
		RTE_LOG(ERR, USER1, "rcv_handle: port %u supports %u RX / %u TX queues\n",
			port, info.max_rx_queues, info.max_tx_queues);
		return -1;
	}
	if (nb_q > 1) {
		conf.rxmode.mq_mode = RTE_ETH_MQ_RX_RSS;
		conf.rx_adv_conf.rss_conf.rss_hf =
			(RTE_ETH_RSS_IP | RTE_ETH_RSS_TCP) & info.flow_type_rss_offloads;
		if (!conf.rx_adv_conf.rss_conf.rss_hf) {
			conf.rxmode.mq_mode = RTE_ETH_MQ_RX_NONE;
			RTE_LOG(WARNING, USER1,
				"rcv_handle: port %u has no IP/TCP RSS; queues are not load-balanced\n",
				port);
		}
	}
	rc = rte_eth_dev_configure(port, nb_q, nb_q, &conf);
	if (rc)
		return rc;
	for (uint16_t q = 0; q < nb_q; q++) {
		rc = rte_eth_rx_queue_setup(port, q, RX_DESC,
					    rte_eth_dev_socket_id(port), NULL, c->mp);
		if (rc)
			return rc;
		rc = rte_eth_tx_queue_setup(port, q, TX_DESC,
					    rte_eth_dev_socket_id(port), NULL);
		if (rc)
			return rc;
	}
	if (promisc)
		rte_eth_promiscuous_enable(port);
	return rte_eth_dev_start(port);
}

/* SmartNIC packet filtering: in hardware, TCP to the
 * scanner address goes to the worker queues (RSS) and every other frame is
 * dropped, so the CPU never sees unrelated traffic.  Without --banners only
 * SYN-ACKs are kept.  Best-effort: on NICs or vdevs without rte_flow the
 * software classifier still applies. */
static void
install_hw_filter(const struct rcv_cfg *c)
{
	struct rte_flow_attr attr = { .ingress = 1, .priority = 0 };
	struct rte_flow_item_eth eth_spec = {0}, eth_mask = {0};
	struct rte_flow_item_ipv4 ip_spec = {0}, ip_mask = {0};
	struct rte_flow_item_tcp tcp_spec = {0}, tcp_mask = {0};
	uint16_t queues[RTE_MAX_QUEUES_PER_PORT];
	struct rte_flow_action_rss rss = {0};
	struct rte_flow_action_queue queue = { .index = 0 };
	struct rte_flow_error err = {0};
	struct rte_flow *flow;

	eth_spec.hdr.ether_type = rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4);
	eth_mask.hdr.ether_type = 0xffff;
	ip_spec.hdr.next_proto_id = IPPROTO_TCP;
	ip_mask.hdr.next_proto_id = 0xff;
	ip_spec.hdr.dst_addr = rte_cpu_to_be_32(c->src_ip);
	ip_mask.hdr.dst_addr = 0xffffffff;
	if (!c->banners) {
		tcp_spec.hdr.tcp_flags = RTE_TCP_SYN_FLAG | RTE_TCP_ACK_FLAG;
		tcp_mask.hdr.tcp_flags = RTE_TCP_SYN_FLAG | RTE_TCP_ACK_FLAG;
	}
	for (uint16_t q = 0; q < c->nb_queues; q++)
		queues[q] = q;
	rss.types = RTE_ETH_RSS_IP | RTE_ETH_RSS_TCP;
	rss.queue_num = c->nb_queues;
	rss.queue = queues;

	struct rte_flow_item pattern[] = {
		{ .type = RTE_FLOW_ITEM_TYPE_ETH,  .spec = &eth_spec,  .mask = &eth_mask },
		{ .type = RTE_FLOW_ITEM_TYPE_IPV4, .spec = &ip_spec,   .mask = &ip_mask },
		{ .type = RTE_FLOW_ITEM_TYPE_TCP,
		  .spec = c->banners ? NULL : &tcp_spec,
		  .mask = c->banners ? NULL : &tcp_mask },
		{ .type = RTE_FLOW_ITEM_TYPE_END },
	};
	struct rte_flow_action action[] = {
		c->nb_queues > 1
			? (struct rte_flow_action){ .type = RTE_FLOW_ACTION_TYPE_RSS, .conf = &rss }
			: (struct rte_flow_action){ .type = RTE_FLOW_ACTION_TYPE_QUEUE, .conf = &queue },
		{ .type = RTE_FLOW_ACTION_TYPE_END },
	};

	if (rte_flow_validate(c->port_id, &attr, pattern, action, &err) != 0 ||
	    !(flow = rte_flow_create(c->port_id, &attr, pattern, action, &err))) {
		RTE_LOG(INFO, USER1,
			"rcv_handle: rte_flow response filter unavailable (%s); "
			"using the software classifier only\n",
			err.message ? err.message : "n/a");
		return;
	}
	RTE_LOG(INFO, USER1, "rcv_handle: SmartNIC response filter offloaded (%u queue%s)\n",
		c->nb_queues, c->nb_queues > 1 ? "s, RSS" : "");

	/* Lower priority catch-all: drop everything else in hardware. */
	struct rte_flow_attr dattr = { .ingress = 1, .priority = 1 };
	struct rte_flow_item dpat[] = {
		{ .type = RTE_FLOW_ITEM_TYPE_ETH },
		{ .type = RTE_FLOW_ITEM_TYPE_END },
	};
	struct rte_flow_action dact[] = {
		{ .type = RTE_FLOW_ACTION_TYPE_DROP },
		{ .type = RTE_FLOW_ACTION_TYPE_END },
	};
	if (!rte_flow_create(c->port_id, &dattr, dpat, dact, &err))
		RTE_LOG(INFO, USER1, "rcv_handle: hardware drop of other traffic unavailable (%s)\n",
			err.message ? err.message : "n/a");
}

/* ---- result writer (main lcore) -------------------------------------- */

static void
escape_banner(const struct result *r, char *out, size_t cap)
{
	size_t o = 0;
	for (uint8_t i = 0; i < r->blen && o + 5 < cap; i++) {
		unsigned char ch = (unsigned char)r->banner[i];
		if (ch == '\r' || ch == '\n') {
			if (o && out[o - 1] == ' ')
				continue;
			out[o++] = ' ';
		} else if (ch < 0x20 || ch >= 0x7f || ch == '\\') {
			o += (size_t)snprintf(out + o, cap - o, "\\x%02x", ch);
		} else {
			out[o++] = (char)ch;
		}
	}
	while (o && out[o - 1] == ' ')
		o--;
	out[o] = 0;
}

static void
write_result(const struct result *r, FILE *out, struct redis_out *rd,
	     const char *prefix)
{
	char target[32], banner[512], key[96];
	struct in_addr a = { .s_addr = htonl(r->ip) };
	int tl;

	inet_ntop(AF_INET, &a, target, sizeof(target));
	tl = (int)strlen(target);
	tl += snprintf(target + tl, sizeof(target) - (size_t)tl, ":%u", r->port);

	if (r->kind == SCAN_OPEN) {
		fprintf(out, "OPEN %s\n", target);
		if (rd) {
			snprintf(key, sizeof(key), "%s:open", prefix);
			const char *argv[] = { "SADD", key, target };
			size_t lens[] = { 4, strlen(key), (size_t)tl };
			redis_cmd(rd, 3, argv, lens);
		}
		return;
	}
	escape_banner(r, banner, sizeof(banner));
	fprintf(out, "SERVICE %s %s %s\n", target, r->service, banner);
	if (rd) {
		snprintf(key, sizeof(key), "%s:service", prefix);
		const char *a1[] = { "HSET", key, target, r->service };
		size_t l1[] = { 4, strlen(key), (size_t)tl, strlen(r->service) };
		redis_cmd(rd, 4, a1, l1);
		snprintf(key, sizeof(key), "%s:banner", prefix);
		const char *a2[] = { "HSET", key, target, r->banner };
		size_t l2[] = { 4, strlen(key), (size_t)tl, r->blen };
		redis_cmd(rd, 4, a2, l2);
	}
}

static unsigned
drain_results(struct rcv_cfg *c, FILE *out, struct redis_out *rd, const char *prefix)
{
	struct result rs[256];
	unsigned n = rte_ring_sc_dequeue_burst_elem(c->results, rs, sizeof(rs[0]),
						     RTE_DIM(rs), NULL);
	for (unsigned i = 0; i < n; i++)
		write_result(&rs[i], out, rd, prefix);
	if (n) {
		fflush(out);
		if (rd && redis_flush(rd) != 0) {
			fprintf(stderr, "rcv_handle: Redis write failed; continuing with file output\n");
			redis_close(rd);
			rd->fd = -1;
		}
	}
	return n;
}

static void
usage(void)
{
	fprintf(stderr,
		"usage: rcv_handle [EAL] -- --src-ip IP --key HEX --scan-addresses A-B|CIDR\n"
		"         --scan-ports P-Q [--config probe.yaml] [-q QUEUES] [-p PORTMASK]\n"
		"         [-x promisc] [-s stats] [-o FILE] [--banners] [--redis HOST:PORT]\n"
		"         [--redis-prefix P] [--gpu] [--duration SEC]\n"
		"Needs QUEUES worker lcores plus the main lcore (-l).\n");
}

int
main(int argc, char **argv)
{
	struct rcv_cfg c = { .port_id = 0, .nb_queues = 1 };
	struct scan_config yaml = { .n = 0 };
	static struct worker ws[RTE_MAX_LCORE];
	struct redis_out redis, *rd = NULL;
	const char *out_path = NULL, *addr_arg = NULL, *port_arg = NULL,
		   *src_arg = NULL, *key_arg = NULL, *redis_arg = NULL,
		   *prefix = "dpdkscan", *v;
	double duration = 0;
	int promisc = 0, ch;
	unsigned lcore, i;
	FILE *out = stdout;

	int rc = rte_eal_init(argc, argv);
	if (rc < 0)
		rte_exit(EXIT_FAILURE, "EAL init failed\n");
	argc -= rc; argv += rc;

	static struct option opts[] = {
		{"config",         required_argument, 0, 'c'},
		{"queues",         required_argument, 0, 'q'},
		{"portmask",       required_argument, 0, 'p'},
		{"promisc",        no_argument,       0, 'x'},
		{"stats",          no_argument,       0, 's'},
		{"output",         required_argument, 0, 'o'},
		{"src-ip",         required_argument, 0, 'i'},
		{"key",            required_argument, 0, 'K'},
		{"scan-addresses", required_argument, 0, 'a'},
		{"scan-ports",     required_argument, 0, 'P'},
		{"banners",        no_argument,       0, 'B'},
		{"redis",          required_argument, 0, 'r'},
		{"redis-prefix",   required_argument, 0, 'f'},
		{"gpu",            no_argument,       0, 'g'},
		{"duration",       required_argument, 0, 'd'},
		{"help",           no_argument,       0, 'h'},
		{0, 0, 0, 0}
	};

	for (i = 1; i + 1 < (unsigned)argc; i++)
		if (!strcmp(argv[i], "--config") && cfg_load(&yaml, argv[i + 1]) != 0)
			rte_exit(EXIT_FAILURE, "cannot read %s\n", argv[i + 1]);
	addr_arg = cfg_get(&yaml, "scan.addresses");
	port_arg = cfg_get(&yaml, "scan.ports");
	src_arg = cfg_get(&yaml, "nic.src_ip");
	out_path = cfg_get(&yaml, "output.results");
	redis_arg = cfg_get(&yaml, "output.redis");
	if ((v = cfg_get(&yaml, "output.redis_prefix")))
		prefix = v;
	if ((v = cfg_get(&yaml, "nic.queues")))
		c.nb_queues = (uint16_t)atoi(v);
	if ((v = cfg_get(&yaml, "nic.portmask")))
		c.port_id = (uint16_t)__builtin_ctz((unsigned)strtoul(v, NULL, 0) | 1u);
	if ((v = cfg_get(&yaml, "probes.banners")))
		c.banners = cfg_bool(v);
	if ((v = cfg_get(&yaml, "gpu.enabled")))
		c.gpu = cfg_bool(v);
	if (redis_arg && !*redis_arg)
		redis_arg = NULL;

	while ((ch = getopt_long(argc, argv, "c:q:p:xso:i:K:a:P:Br:f:gd:h", opts, NULL)) != -1) {
		switch (ch) {
		case 'c': break;
		case 'q': c.nb_queues = (uint16_t)atoi(optarg); break;
		case 'p': c.port_id = (uint16_t)__builtin_ctz((unsigned)strtoul(optarg, NULL, 0) | 1u); break;
		case 'x': promisc = 1; break;
		case 's': c.stats = 1; break;
		case 'o': out_path = optarg; break;
		case 'i': src_arg = optarg; break;
		case 'K': key_arg = optarg; break;
		case 'a': addr_arg = optarg; break;
		case 'P': port_arg = optarg; break;
		case 'B': c.banners = 1; break;
		case 'r': redis_arg = optarg; break;
		case 'f': prefix = optarg; break;
		case 'g': c.gpu = 1; break;
		case 'd': duration = atof(optarg); break;
		default: usage(); return ch == 'h' ? 0 : 1;
		}
	}
	if (!src_arg || !key_arg || !addr_arg || !port_arg) {
		usage();
		rte_exit(EXIT_FAILURE,
			 "--src-ip, --key, --scan-addresses and --scan-ports are required\n");
	}
	if (parse_ipv4(src_arg, &c.src_ip))
		rte_exit(EXIT_FAILURE, "bad --src-ip: %s\n", src_arg);
	if (parse_ip_range(addr_arg, &c.space.ip_start, &c.space.ip_end) ||
	    parse_port_range(port_arg, &c.space.port_start, &c.space.port_end))
		rte_exit(EXIT_FAILURE, "bad scan space\n");
	c.key = strtoull(key_arg, NULL, 16);
#ifndef SCAN_WITH_GPU
	if (c.gpu)
		rte_exit(EXIT_FAILURE, "built without GPU support (meson -Dgpu=true)\n");
#endif
	if (c.nb_queues == 0 || c.nb_queues > rte_lcore_count() - 1)
		rte_exit(EXIT_FAILURE, "need %u worker lcores for %u queues (have %u)\n",
			 c.nb_queues, c.nb_queues, rte_lcore_count() - 1);

	uint64_t bits = space_size(&c.space);
	if (bits > MAX_BITMAP_BITS)
		rte_exit(EXIT_FAILURE, "scan space too large for one rcv_handle "
			 "(%" PRIu64 " targets); split it\n", bits);
	c.open_bm = calloc((bits + 63) / 64, sizeof(uint64_t));
	c.svc_bm = c.banners ? calloc((bits + 63) / 64, sizeof(uint64_t)) : NULL;
	if (!c.open_bm || (c.banners && !c.svc_bm))
		rte_exit(EXIT_FAILURE, "cannot allocate the dedup bitmaps\n");

	c.results = rte_ring_create_elem("RESULTS", sizeof(struct result), RESULT_RING,
					 rte_socket_id(), RING_F_SC_DEQ);
	if (!c.results)
		rte_exit(EXIT_FAILURE, "result ring create failed\n");
	if (out_path) {
		out = fopen(out_path, "w");
		if (!out)
			rte_exit(EXIT_FAILURE, "cannot open %s\n", out_path);
	}
	if (redis_arg) {
		if (redis_open(&redis, redis_arg) != 0)
			rte_exit(EXIT_FAILURE, "cannot connect to Redis at %s\n", redis_arg);
		rd = &redis;
	}

	unsigned nb_mbufs = c.nb_queues * (RX_DESC + TX_DESC + 2 * BURST + MBUF_CACHE) + 4096;
#ifdef SCAN_WITH_GPU
	if (c.gpu)
		nb_mbufs += c.nb_queues * GPU_BATCH;
#endif
	c.mp = rte_pktmbuf_pool_create("RCV_POOL", nb_mbufs, MBUF_CACHE, 0,
				       RTE_MBUF_DEFAULT_BUF_SIZE, rte_socket_id());
	if (!c.mp)
		rte_exit(EXIT_FAILURE, "mempool create failed\n");
	if (port_init(&c, promisc) < 0)
		rte_exit(EXIT_FAILURE, "port %u init failed\n", c.port_id);
	install_hw_filter(&c);

	signal(SIGINT, handle_signal);
	signal(SIGTERM, handle_signal);

	i = 0;
	RTE_LCORE_FOREACH_WORKER(lcore) {
		if (i == c.nb_queues)
			break;
		ws[i].c = &c;
		ws[i].queue = (uint16_t)i;
		rte_eal_remote_launch(rx_loop, &ws[i], lcore);
		i++;
	}

	/* Main lcore: the single writer of results (file + Redis). */
	uint64_t hz = rte_get_timer_hz(), start = rte_get_timer_cycles();
	while (!force_quit) {
		if (!drain_results(&c, out, rd && rd->fd >= 0 ? rd : NULL, prefix))
			usleep(1000);
		if (duration > 0 && rte_get_timer_cycles() - start > duration * hz)
			force_quit = 1;
	}
	rte_eal_mp_wait_lcore();
	while (drain_results(&c, out, rd && rd->fd >= 0 ? rd : NULL, prefix))
		;

	if (c.stats) {
		struct worker t = {0};
		for (i = 0; i < c.nb_queues; i++) {
			t.seen += ws[i].seen; t.open += ws[i].open;
			t.closed += ws[i].closed; t.data += ws[i].data;
			t.dup += ws[i].dup; t.dropped += ws[i].dropped;
			t.gpu_batches += ws[i].gpu_batches;
		}
		if (c.gpu)
			fprintf(stderr, "rcv_handle: %" PRIu64 " GPU batches\n", t.gpu_batches);
		fprintf(stderr, "rcv_handle: %" PRIu64 " pkts seen, %" PRIu64 " open, %" PRIu64
			" closed, %" PRIu64 " banners, %" PRIu64 " duplicates, %" PRIu64
			" results dropped%s\n", t.seen, t.open, t.closed, t.data, t.dup,
			t.dropped, rd ? (rd->errors ? ", Redis errors" : ", Redis ok") : "");
	}
	if (rd && rd->fd >= 0)
		redis_close(rd);
	if (out != stdout)
		fclose(out);
	rte_eth_dev_stop(c.port_id);
	rte_eth_dev_close(c.port_id);
	rte_eal_cleanup();
	return 0;
}
