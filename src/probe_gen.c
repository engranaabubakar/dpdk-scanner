/* SPDX-License-Identifier: MIT
 *
 * DPDK-based probe generator: initialise EAL and a mempool,
 * bring up the port, then for each (target IP, target port) in the configured
 * scan space craft a TCP SYN probe with a random source port and enqueue it on
 * a transmit queue.  Response classification is done by src/rcv_handle.c (or
 * the XDP program in ebpf/).
 *
 *  - One TX worker per worker lcore, each with its
 *    own TX queue and its own partition of the scan space.
 *  - The scan space is walked through a bijective permutation, so
 *    every target is probed exactly once; the rate is paced by a token bucket
 *    and, with --adaptive, follows the spare bandwidth of the link.
 *  - Each probe's ISN is a keyed cookie (src/cookie.h) so the
 *    receive side can tell probe replies from normal traffic.
 *  - SmartNIC IPv4+TCP TX checksum offload.
 *  - --evasive sends OS-like SYNs (TTL, IP ID, TCP options) in a
 *    randomised order with randomised burst sizes.
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <getopt.h>
#include <signal.h>
#include <unistd.h>

#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_lcore.h>
#include <rte_launch.h>
#include <rte_mbuf.h>
#include <rte_ether.h>
#include <rte_ip.h>
#include <rte_tcp.h>
#include <rte_cycles.h>
#include <rte_pause.h>
#include <rte_random.h>

#include "scan_common.h"

#define MBUF_CACHE 256
#define BURST      64
#define TX_DESC    4096
#define MAX_WORKERS RTE_MAX_LCORE
#define PROBE_LEN  (sizeof(struct rte_ether_hdr) + sizeof(struct rte_ipv4_hdr) + \
                    sizeof(struct rte_tcp_hdr))
#define EVASIVE_OPT_LEN 20u   /* MSS, SACK-permitted, timestamps, NOP, wscale */
#define PROBE_LEN_MAX (PROBE_LEN + EVASIVE_OPT_LEN)

struct scan_cfg {
	struct scan_space space;
	uint32_t src_ip;             /* host order */
	uint64_t key;                /* cookie / permutation secret */
	uint64_t pps;                /* max rate; 0 = unpaced (line rate) */
	int adaptive;                /* follow spare link bandwidth */
	double link_share;           /* fraction of the link the scan may use */
	int randomize, evasive;
	uint16_t port_id;
	uint16_t nb_workers;
	struct rte_ether_addr dst_mac;
	struct scan_perm perm;
};

struct worker {
	const struct scan_cfg *c;
	struct rte_mempool *mp;
	uint16_t queue;
	uint64_t lo, hi;             /* shard of permuted positions */
	volatile uint64_t sent, sent_bytes;
	volatile int done;
} __rte_cache_aligned;

static volatile int force_quit;
static volatile uint64_t cur_pps;    /* global rate; split across workers */
static void handle_signal(int s) { (void)s; force_quit = 1; }

static uint16_t
ipv4_csum(const void *buf, size_t len)
{
	const uint16_t *p = buf;
	uint32_t sum = 0;
	for (; len > 1; len -= 2)
		sum += *p++;
	if (len)
		sum += *(const uint8_t *)p;
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return (uint16_t)~sum;
}

/* Craft one TCP SYN probe into a raw L2 buffer (>= PROBE_LEN_MAX bytes) and
 * return its length.  Factored out so the layout can be unit-tested without
 * EAL (tests/test_probe.c).
 * With hw_cksum the IP and TCP checksums are left to the NIC (SmartNIC
 * offload): ip->hdr_checksum is zeroed and the TCP field
 * carries only the pseudo-header checksum, as DPDK TX checksum offload
 * requires.  The caller must then set the mbuf ol_flags / l2_len / l3_len.
 * With evasive the SYN mimics a common OS stack. */
uint32_t
build_syn_ex(uint8_t *buf, const struct rte_ether_addr *dst_mac,
	     const struct rte_ether_addr *src_mac,
	     uint32_t dst_ip, uint16_t dst_port, uint32_t src_ip,
	     uint16_t src_port, uint32_t seq, int hw_cksum, int evasive)
{
	struct rte_ether_hdr *eth = (struct rte_ether_hdr *)buf;
	struct rte_ipv4_hdr *ip = (void *)(eth + 1);
	struct rte_tcp_hdr *tcp = (void *)(ip + 1);
	uint32_t optlen = evasive ? EVASIVE_OPT_LEN : 0;
	uint32_t len = PROBE_LEN + optlen;

	rte_ether_addr_copy(dst_mac, &eth->dst_addr);
	rte_ether_addr_copy(src_mac, &eth->src_addr);
	eth->ether_type = rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4);

	memset(ip, 0, sizeof(*ip));
	ip->version_ihl = RTE_IPV4_VHL_DEF;
	ip->time_to_live = 64;
	ip->next_proto_id = IPPROTO_TCP;
	ip->total_length = rte_cpu_to_be_16(len - sizeof(*eth));
	ip->src_addr = rte_cpu_to_be_32(src_ip);
	ip->dst_addr = rte_cpu_to_be_32(dst_ip);

	memset(tcp, 0, sizeof(*tcp));
	tcp->src_port = rte_cpu_to_be_16(src_port);
	tcp->dst_port = rte_cpu_to_be_16(dst_port);
	tcp->sent_seq = rte_cpu_to_be_32(seq);
	tcp->data_off = (uint8_t)(((sizeof(*tcp) + optlen) / 4) << 4);
	tcp->tcp_flags = RTE_TCP_SYN_FLAG;
	tcp->rx_win = rte_cpu_to_be_16(64240);

	if (evasive) {
		uint8_t *o = (uint8_t *)(tcp + 1);
		uint32_t tsval = (uint32_t)rte_rand();
		uint64_t r = rte_rand();
		/* Linux / Windows-like TTL, random IP ID, DF set. */
		ip->time_to_live = (r & 1) ? 128 : 64;
		ip->packet_id = (uint16_t)(r >> 8);
		ip->fragment_offset = rte_cpu_to_be_16(RTE_IPV4_HDR_DF_FLAG);
		/* MSS 1460, SACK-permitted, timestamps, NOP, window scale 7 */
		o[0] = 2; o[1] = 4; o[2] = 0x05; o[3] = 0xb4;
		o[4] = 4; o[5] = 2;
		o[6] = 8; o[7] = 10;
		o[8] = (uint8_t)(tsval >> 24); o[9] = (uint8_t)(tsval >> 16);
		o[10] = (uint8_t)(tsval >> 8); o[11] = (uint8_t)tsval;
		o[12] = o[13] = o[14] = o[15] = 0;
		o[16] = 1;
		o[17] = 3; o[18] = 3; o[19] = 7;
	}

	ip->hdr_checksum = hw_cksum ? 0 : ipv4_csum(ip, sizeof(*ip));
	tcp->cksum = hw_cksum ? rte_ipv4_phdr_cksum(ip, RTE_MBUF_F_TX_TCP_CKSUM)
			      : rte_ipv4_udptcp_cksum(ip, tcp);
	return len;
}

/* Original API (random source port and ISN, plain SYN); kept for the tests. */
void
build_syn_raw(uint8_t *buf, const struct rte_ether_addr *dst_mac,
	      const struct rte_ether_addr *src_mac,
	      uint32_t dst_ip, uint16_t dst_port, uint32_t src_ip, int hw_cksum)
{
	build_syn_ex(buf, dst_mac, src_mac, dst_ip, dst_port, src_ip,
		     (uint16_t)(1024 + (rte_rand() & 0x7fff)),
		     (uint32_t)rte_rand(), hw_cksum, 0);
}

/* Set by port_init() when the NIC advertises IPv4+TCP TX checksum offload. */
static int tx_hw_cksum;

/* Craft the probe for target (dst_ip, dst_port) into an mbuf.  The source port
 * is random; the ISN is the keyed cookie. */
static void
build_syn(struct rte_mbuf *m, const struct scan_cfg *c,
	  const struct rte_ether_addr *src_mac, uint32_t dst_ip, uint16_t dst_port)
{
	uint16_t sport = (uint16_t)(1024 + (rte_rand() & 0x7fff));
	uint32_t seq = probe_cookie(c->key, c->src_ip, dst_ip, sport, dst_port);

	m->data_len = m->pkt_len =
		build_syn_ex(rte_pktmbuf_mtod(m, uint8_t *), &c->dst_mac, src_mac,
			     dst_ip, dst_port, c->src_ip, sport, seq,
			     tx_hw_cksum, c->evasive);
	if (tx_hw_cksum) {
		m->l2_len = sizeof(struct rte_ether_hdr);
		m->l3_len = sizeof(struct rte_ipv4_hdr);
		m->ol_flags |= RTE_MBUF_F_TX_IPV4 | RTE_MBUF_F_TX_IP_CKSUM |
			       RTE_MBUF_F_TX_TCP_CKSUM;
	}
}

/* One TX worker: walk its shard of the permuted scan space in bursts, paced
 * by a token bucket at its share of the (possibly adaptive) global rate. */
static int
tx_loop(void *arg)
{
	struct worker *w = arg;
	const struct scan_cfg *c = w->c;
	struct rte_mbuf *bufs[BURST];
	struct rte_ether_addr src_mac;
	const uint64_t hz = rte_get_timer_hz();
	uint64_t last = rte_get_timer_cycles();
	double tokens = 0;
	uint64_t pos = w->lo;

	rte_eth_macaddr_get(c->port_id, &src_mac);

	while (pos < w->hi && !force_quit) {
		uint16_t want = BURST, n, sent = 0;
		uint64_t pps = cur_pps;

		if (c->evasive)
			want = (uint16_t)(1 + rte_rand_max(BURST));
		if (want > w->hi - pos)
			want = (uint16_t)(w->hi - pos);

		if (pps) {
			for (;;) {
				uint64_t now = rte_get_timer_cycles();
				tokens += (double)(now - last) *
					  ((double)pps / c->nb_workers) / hz;
				last = now;
				if (tokens > BURST * 2.0)
					tokens = BURST * 2.0;   /* bound bursts */
				if (tokens >= 1.0 || force_quit)
					break;
				rte_pause();
				pps = cur_pps;
			}
			if (tokens < want)
				want = (uint16_t)tokens;
			if (want == 0)
				want = 1;
			tokens -= want;
		}

		if (rte_pktmbuf_alloc_bulk(w->mp, bufs, want) != 0)
			continue;
		for (n = 0; n < want; n++) {
			uint32_t ip; uint16_t port;
			space_target(&c->space, perm_at(&c->perm, pos + n), &ip, &port);
			build_syn(bufs[n], c, &src_mac, ip, port);
			w->sent_bytes += bufs[n]->pkt_len;
		}
		while (sent < want && !force_quit)
			sent += rte_eth_tx_burst(c->port_id, w->queue,
						 bufs + sent, want - sent);
		if (sent < want)
			rte_pktmbuf_free_bulk(bufs + sent, want - sent);
		pos += want;
		w->sent += sent;
	}
	w->done = 1;
	return 0;
}

static int
port_init(uint16_t port, uint16_t nb_tx, struct rte_mempool *mp)
{
	struct rte_eth_conf conf = {0};
	struct rte_eth_dev_info info;
	struct rte_eth_txconf txconf;
	const uint64_t want = RTE_ETH_TX_OFFLOAD_IPV4_CKSUM |
			      RTE_ETH_TX_OFFLOAD_TCP_CKSUM;
	int rc;

	if (!rte_eth_dev_is_valid_port(port))
		return -1;
	rc = rte_eth_dev_info_get(port, &info);
	if (rc)
		return rc;
	if (nb_tx > info.max_tx_queues) {
		RTE_LOG(ERR, USER1, "probe_gen: port %u has only %u TX queues\n",
			port, info.max_tx_queues);
		return -1;
	}

	/* SmartNIC checksum offload: enable it only if the
	 * NIC advertises it; otherwise fall back to the software checksum path. */
	if ((info.tx_offload_capa & want) == want) {
		conf.txmode.offloads |= want;
		tx_hw_cksum = 1;
		RTE_LOG(INFO, USER1, "probe_gen: SmartNIC TX IPv4+TCP checksum offload enabled\n");
	} else {
		RTE_LOG(INFO, USER1, "probe_gen: NIC lacks TX checksum offload; using software checksum\n");
	}
	if (info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE)
		conf.txmode.offloads |= RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE;

	rc = rte_eth_dev_configure(port, 1, nb_tx, &conf);
	if (rc)
		return rc;
	rc = rte_eth_rx_queue_setup(port, 0, 512,
				    rte_eth_dev_socket_id(port), NULL, mp);
	if (rc)
		return rc;
	txconf = info.default_txconf;
	txconf.offloads = conf.txmode.offloads;
	for (uint16_t q = 0; q < nb_tx; q++) {
		rc = rte_eth_tx_queue_setup(port, q, TX_DESC,
					    rte_eth_dev_socket_id(port), &txconf);
		if (rc)
			return rc;
	}
	return rte_eth_dev_start(port);
}

/* Adaptive rate: every 100 ms measure the port's non-probe TX
 * load and give the scan the remaining share of the link, capped at --pps. */
static void
adapt_rate(const struct scan_cfg *c, struct worker *ws, uint64_t *prev_obytes,
	   uint64_t *prev_probe_bytes, uint64_t *prev_tsc)
{
	static double other_ewma;
	struct rte_eth_stats st;
	struct rte_eth_link link;
	uint64_t now = rte_get_timer_cycles(), probe_bytes = 0;
	double dt, other_bps, spare_bps, pps;

	if (rte_eth_stats_get(c->port_id, &st) != 0 ||
	    rte_eth_link_get_nowait(c->port_id, &link) != 0 ||
	    link.link_speed == 0 || link.link_speed == RTE_ETH_SPEED_NUM_UNKNOWN)
		return;
	for (unsigned i = 0; i < c->nb_workers; i++)
		probe_bytes += ws[i].sent_bytes;
	dt = (double)(now - *prev_tsc) / rte_get_timer_hz();
	if (dt <= 0)
		return;
	/* The two counters are read at slightly different instants, so a single
	 * sample can go negative; average before clamping to avoid a bias. */
	other_bps = 8.0 * ((double)(st.obytes - *prev_obytes) -
			   (double)(probe_bytes - *prev_probe_bytes)) / dt;
	other_ewma = 0.7 * other_ewma + 0.3 * other_bps;
	spare_bps = (double)link.link_speed * 1e6 * c->link_share -
		    RTE_MAX(other_ewma, 0.0);
	/* 60 B minimum frame + 4 B FCS + 20 B preamble/IFG on the wire */
	pps = spare_bps /
	      (8.0 * (RTE_MAX(c->evasive ? PROBE_LEN_MAX : PROBE_LEN, 60u) + 24));
	if (pps < 1000)
		pps = 1000;
	if (c->pps && pps > c->pps)
		pps = (double)c->pps;
	/* EWMA so the rate follows the load without oscillating */
	cur_pps = (uint64_t)(0.5 * cur_pps + 0.5 * pps);
	*prev_obytes = st.obytes;
	*prev_probe_bytes = probe_bytes;
	*prev_tsc = now;
}

static void
usage(const char *p)
{
	printf("%s [EAL opts] -- [--config probe.yaml] --scan-addresses A-B|CIDR\n"
	       "    --scan-ports P-Q --src-ip IP --key HEX [--pps N] [--adaptive]\n"
	       "    [--link-share F] [--randomize] [--evasive] [--dst-mac MAC]\n"
	       "    [--portmask MASK] [--stats]\n"
	       "One TX worker runs per worker lcore (-l); the main lcore paces.\n", p);
}

int
main(int argc, char **argv)
{
	struct scan_cfg c = { .pps = 0, .link_share = 0.9 };
	struct scan_config yaml = { .n = 0 };
	static struct worker ws[MAX_WORKERS];
	struct rte_mempool *mp;
	const char *addr_arg = NULL, *port_arg = NULL, *mac_arg = NULL,
		   *src_arg = NULL, *key_arg = NULL, *v;
	int rc, ch, stats = 0;
	unsigned lcore, i;

	rc = rte_eal_init(argc, argv);
	if (rc < 0)
		rte_exit(EXIT_FAILURE, "EAL init failed\n");
	argc -= rc; argv += rc;

	static struct option opts[] = {
		{"config",         required_argument, 0, 'c'},
		{"scan-addresses", required_argument, 0, 'a'},
		{"scan-ports",     required_argument, 0, 'p'},
		{"src-ip",         required_argument, 0, 'i'},
		{"key",            required_argument, 0, 'K'},
		{"pps",            required_argument, 0, 'r'},
		{"adaptive",       no_argument,       0, 'A'},
		{"link-share",     required_argument, 0, 'L'},
		{"randomize",      no_argument,       0, 'R'},
		{"evasive",        no_argument,       0, 'E'},
		{"dst-mac",        required_argument, 0, 'm'},
		{"portmask",       required_argument, 0, 'k'},
		{"stats",          no_argument,       0, 's'},
		{"help",           no_argument,       0, 'h'},
		{0, 0, 0, 0}
	};

	/* Load the YAML file first so the command line overrides it. */
	for (i = 1; i + 1 < (unsigned)argc; i++)
		if (!strcmp(argv[i], "--config") && cfg_load(&yaml, argv[i + 1]) != 0)
			rte_exit(EXIT_FAILURE, "cannot read %s\n", argv[i + 1]);
	addr_arg = cfg_get(&yaml, "scan.addresses");
	port_arg = cfg_get(&yaml, "scan.ports");
	src_arg = cfg_get(&yaml, "nic.src_ip");
	mac_arg = cfg_get(&yaml, "nic.dst_mac");
	if ((v = cfg_get(&yaml, "rate.pps")))
		c.pps = strtoull(v, NULL, 10);
	if ((v = cfg_get(&yaml, "rate.adaptive")))
		c.adaptive = cfg_bool(v);
	if ((v = cfg_get(&yaml, "rate.link_share")))
		c.link_share = atof(v);
	if ((v = cfg_get(&yaml, "scan.randomize")))
		c.randomize = cfg_bool(v);
	if ((v = cfg_get(&yaml, "scan.evasive")))
		c.evasive = cfg_bool(v);
	if ((v = cfg_get(&yaml, "nic.portmask")))
		c.port_id = (uint16_t)__builtin_ctz((unsigned)strtoul(v, NULL, 0) | 1u);

	while ((ch = getopt_long(argc, argv, "c:a:p:i:K:r:AL:REm:k:sh", opts, NULL)) != -1) {
		switch (ch) {
		case 'c': break;
		case 'a': addr_arg = optarg; break;
		case 'p': port_arg = optarg; break;
		case 'i': src_arg = optarg; break;
		case 'K': key_arg = optarg; break;
		case 'r': c.pps = strtoull(optarg, NULL, 10); break;
		case 'A': c.adaptive = 1; break;
		case 'L': c.link_share = atof(optarg); break;
		case 'R': c.randomize = 1; break;
		case 'E': c.evasive = 1; break;
		case 'm': mac_arg = optarg; break;
		case 'k': c.port_id = (uint16_t)__builtin_ctz((unsigned)strtoul(optarg, NULL, 0) | 1u); break;
		case 's': stats = 1; break;
		case 'h': default: usage(argv[0]); return 0;
		}
	}
	if (!addr_arg || !port_arg || !src_arg || !key_arg) {
		usage(argv[0]);
		rte_exit(EXIT_FAILURE,
			 "--scan-addresses, --scan-ports, --src-ip and --key are required\n");
	}
	if (parse_ip_range(addr_arg, &c.space.ip_start, &c.space.ip_end))
		rte_exit(EXIT_FAILURE, "bad address range: %s\n", addr_arg);
	if (parse_port_range(port_arg, &c.space.port_start, &c.space.port_end))
		rte_exit(EXIT_FAILURE, "bad port range: %s\n", port_arg);
	if (parse_ipv4(src_arg, &c.src_ip))
		rte_exit(EXIT_FAILURE, "bad --src-ip: %s\n", src_arg);
	c.key = strtoull(key_arg, NULL, 16);
	if (mac_arg && rte_ether_unformat_addr(mac_arg, &c.dst_mac) < 0)
		rte_exit(EXIT_FAILURE, "bad --dst-mac\n");
	if (c.link_share <= 0 || c.link_share > 1)
		rte_exit(EXIT_FAILURE, "--link-share must be in (0, 1]\n");
	if (c.evasive)
		c.randomize = 1;
	perm_init(&c.perm, space_size(&c.space), c.key, c.randomize);

	c.nb_workers = (uint16_t)(rte_lcore_count() - 1);
	if (c.nb_workers == 0)
		rte_exit(EXIT_FAILURE, "need at least 2 lcores (main + 1 TX worker)\n");

	unsigned nb_mbufs = c.nb_workers * (TX_DESC + BURST + MBUF_CACHE) + 1024;
	mp = rte_pktmbuf_pool_create("PROBE_POOL", nb_mbufs, MBUF_CACHE, 0,
				     RTE_MBUF_DEFAULT_BUF_SIZE, rte_socket_id());
	if (!mp)
		rte_exit(EXIT_FAILURE, "mempool create failed\n");
	if (port_init(c.port_id, c.nb_workers, mp) < 0)
		rte_exit(EXIT_FAILURE, "port %u init failed\n", c.port_id);

	signal(SIGINT, handle_signal);
	signal(SIGTERM, handle_signal);

	cur_pps = c.pps;
	if (c.adaptive && !cur_pps)
		cur_pps = 100000;   /* start point; the controller takes over */
	RTE_LOG(INFO, USER1, "probe_gen: %" PRIu64 " targets, %u TX workers, %s order%s%s\n",
		space_size(&c.space), c.nb_workers,
		c.randomize ? "randomised" : "sequential",
		c.evasive ? ", evasive" : "", c.adaptive ? ", adaptive rate" : "");

	i = 0;
	RTE_LCORE_FOREACH_WORKER(lcore) {
		ws[i].c = &c;
		ws[i].mp = mp;
		ws[i].queue = (uint16_t)i;
		shard_bounds(space_size(&c.space), i, c.nb_workers, &ws[i].lo, &ws[i].hi);
		rte_eal_remote_launch(tx_loop, &ws[i], lcore);
		i++;
	}

	/* Main lcore: rate control and progress until every worker is done. */
	uint64_t prev_ob = 0, prev_pb = 0, prev_tsc = rte_get_timer_cycles();
	uint64_t next_report = prev_tsc + rte_get_timer_hz();
	struct rte_eth_stats st0;
	if (rte_eth_stats_get(c.port_id, &st0) == 0)
		prev_ob = st0.obytes;
	for (;;) {
		int all_done = 1;
		for (i = 0; i < c.nb_workers; i++)
			all_done &= ws[i].done;
		if (all_done)
			break;
		usleep(100000);
		if (c.adaptive)
			adapt_rate(&c, ws, &prev_ob, &prev_pb, &prev_tsc);
		if (stats && rte_get_timer_cycles() >= next_report) {
			uint64_t s = 0;
			for (i = 0; i < c.nb_workers; i++)
				s += ws[i].sent;
			fprintf(stderr, "probe_gen: %" PRIu64 "/%" PRIu64 " sent, rate %" PRIu64 " pps\n",
				s, space_size(&c.space), cur_pps);
			next_report += rte_get_timer_hz();
		}
	}
	rte_eal_mp_wait_lcore();

	uint64_t total = 0;
	for (i = 0; i < c.nb_workers; i++) {
		rte_eth_tx_done_cleanup(c.port_id, (uint16_t)i, 0);
		total += ws[i].sent;
	}
	printf("probe_gen: %" PRIu64 " SYN probes sent\n", total);

	rte_eth_dev_stop(c.port_id);
	rte_eth_dev_close(c.port_id);
	rte_eal_cleanup();
	return 0;
}
