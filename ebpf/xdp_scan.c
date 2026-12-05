// SPDX-License-Identifier: MIT
//
// Scanner for machines without DPDK.  Works on any Linux interface:
//
//   send:    TCP SYN probes on AF_PACKET sockets (one sender thread per
//            --threads, each on its own shard of the scan space), with the same
//            keyed ISN cookie, duplicate-free permutation, pacing and evasive
//            mode as the DPDK probe_gen;
//   receive: loads ebpf_program.o, attaches it to the interface, writes the scan
//            key and source address into its scan_cfg map, and reads open ports
//            from its open_ports map into the results file (and Redis).
//
// The kernel still sees every reply (XDP_PASS) and resets the half-open
// connections itself, as with any SYN scan.
//
//   sudo ./xdp_scan --iface eth0 --config ../config/probe.yaml [--threads 4]
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <linux/if_ether.h>
#include <linux/if_link.h>
#include <linux/if_packet.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <net/if.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "../src/scan_common.h"
#include "../src/redis_out.h"

#define BATCH 32
#define FRAME_MAX 128
#define MAX_THREADS 64

struct cfg {
	struct scan_space space;
	struct scan_perm perm;
	uint32_t src_ip;
	uint64_t key, pps;
	int evasive, threads, ifindex;
	uint8_t src_mac[6], dst_mac[6];
};

struct sender {
	const struct cfg *c;
	pthread_t tid;
	uint64_t lo, hi;
	_Atomic uint64_t sent;
	uint64_t rng;
};

static volatile sig_atomic_t stop;
static void on_signal(int s) { (void)s; stop = 1; }

static uint64_t
now_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static uint64_t
xorshift(uint64_t *s)
{
	*s ^= *s << 13;
	*s ^= *s >> 7;
	*s ^= *s << 17;
	return *s;
}

static uint16_t
csum_fold(uint32_t sum)
{
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return (uint16_t)~sum;
}

static uint32_t
csum_add(uint32_t sum, const void *buf, size_t len)
{
	// memcpy, not a uint16_t pointer: callers pass structs of other types,
	// and type-punned loads may be reordered at -O2 (strict aliasing).
	const uint8_t *p = buf;
	uint16_t w;
	for (; len > 1; len -= 2, p += 2) {
		memcpy(&w, p, 2);
		sum += w;
	}
	if (len)
		sum += *p;
	return sum;
}

// Build one SYN probe (same layout as probe_gen's build_syn_ex).  Returns length.
static uint32_t
build_probe(uint8_t *buf, const struct cfg *c, uint32_t dst_ip, uint16_t dst_port,
	    uint64_t *rng)
{
	struct ethhdr *eth = (void *)buf;
	struct iphdr *ip = (void *)(eth + 1);
	struct tcphdr *tcp = (void *)(ip + 1);
	uint32_t optlen = c->evasive ? 20 : 0;
	uint32_t tcplen = sizeof(*tcp) + optlen;
	uint16_t sport = (uint16_t)(1024 + (xorshift(rng) & 0x7fff));
	uint32_t seq = probe_cookie(c->key, c->src_ip, dst_ip, sport, dst_port);
	uint32_t sum;
	struct { uint32_t s, d; uint8_t z, p; uint16_t l; } ph;

	memcpy(eth->h_dest, c->dst_mac, 6);
	memcpy(eth->h_source, c->src_mac, 6);
	eth->h_proto = htons(ETH_P_IP);

	memset(ip, 0, sizeof(*ip));
	ip->version = 4;
	ip->ihl = 5;
	ip->ttl = 64;
	ip->protocol = IPPROTO_TCP;
	ip->tot_len = htons((uint16_t)(sizeof(*ip) + tcplen));
	ip->saddr = htonl(c->src_ip);
	ip->daddr = htonl(dst_ip);

	memset(tcp, 0, sizeof(*tcp));
	tcp->source = htons(sport);
	tcp->dest = htons(dst_port);
	tcp->seq = htonl(seq);
	tcp->doff = (uint16_t)(tcplen / 4);
	tcp->syn = 1;
	tcp->window = htons(64240);

	if (c->evasive) {
		uint8_t *o = (uint8_t *)(tcp + 1);
		uint64_t r = xorshift(rng);
		uint32_t tsval = (uint32_t)(r >> 32);
		ip->ttl = (r & 1) ? 128 : 64;
		ip->id = (uint16_t)(r >> 8);
		ip->frag_off = htons(0x4000);   // DF
		o[0] = 2; o[1] = 4; o[2] = 0x05; o[3] = 0xb4;     // MSS 1460
		o[4] = 4; o[5] = 2;                               // SACK permitted
		o[6] = 8; o[7] = 10;                              // timestamps
		o[8] = (uint8_t)(tsval >> 24); o[9] = (uint8_t)(tsval >> 16);
		o[10] = (uint8_t)(tsval >> 8); o[11] = (uint8_t)tsval;
		o[12] = o[13] = o[14] = o[15] = 0;
		o[16] = 1;                                        // NOP
		o[17] = 3; o[18] = 3; o[19] = 7;                  // window scale 7
	}

	ip->check = csum_fold(csum_add(0, ip, sizeof(*ip)));
	ph.s = ip->saddr; ph.d = ip->daddr; ph.z = 0; ph.p = IPPROTO_TCP;
	ph.l = htons((uint16_t)tcplen);
	sum = csum_add(csum_add(0, &ph, sizeof(ph)), tcp, tcplen);
	tcp->check = csum_fold(sum);
	return (uint32_t)(sizeof(*eth) + sizeof(*ip) + tcplen);
}

static int
open_tx_socket(int ifindex)
{
	struct sockaddr_ll sll = { .sll_family = AF_PACKET, .sll_ifindex = ifindex,
				   .sll_protocol = 0 };
	int one = 1, fd = socket(AF_PACKET, SOCK_RAW, 0);   // TX only: protocol 0
	if (fd < 0)
		return -1;
	// skip the qdisc layer for speed; not fatal if unsupported
	setsockopt(fd, SOL_PACKET, PACKET_QDISC_BYPASS, &one, sizeof(one));
	if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

static void *
sender_main(void *arg)
{
	struct sender *s = arg;
	const struct cfg *c = s->c;
	static __thread uint8_t frames[BATCH][FRAME_MAX];
	struct iovec iov[BATCH];
	struct mmsghdr msg[BATCH];
	double tokens = 0, per_ns = c->pps ? (double)c->pps / c->threads / 1e9 : 0;
	uint64_t last = now_ns(), pos = s->lo;
	int fd = open_tx_socket(c->ifindex);

	if (fd < 0) {
		perror("xdp_scan: AF_PACKET socket");
		stop = 1;
		return NULL;
	}
	memset(msg, 0, sizeof(msg));
	while (pos < s->hi && !stop) {
		unsigned want = BATCH, n, done = 0;
		if (c->evasive)
			want = 1 + (unsigned)(xorshift(&s->rng) % BATCH);
		if (want > s->hi - pos)
			want = (unsigned)(s->hi - pos);
		if (per_ns > 0) {
			for (;;) {
				uint64_t t = now_ns();
				tokens += (double)(t - last) * per_ns;
				last = t;
				if (tokens > 2.0 * BATCH)
					tokens = 2.0 * BATCH;
				if (tokens >= 1.0 || stop)
					break;
				struct timespec ts = { 0, (long)((1.0 - tokens) / per_ns) };
				if (ts.tv_nsec > 1000000)
					ts.tv_nsec = 1000000;
				nanosleep(&ts, NULL);
			}
			if (tokens < want)
				want = (unsigned)tokens;
			if (!want)
				want = 1;
			tokens -= want;
		}
		for (n = 0; n < want; n++) {
			uint32_t ip; uint16_t port;
			space_target(&c->space, perm_at(&c->perm, pos + n), &ip, &port);
			iov[n].iov_base = frames[n];
			iov[n].iov_len = build_probe(frames[n], c, ip, port, &s->rng);
			msg[n].msg_hdr.msg_iov = &iov[n];
			msg[n].msg_hdr.msg_iovlen = 1;
		}
		while (done < want && !stop) {
			int r = sendmmsg(fd, msg + done, want - done, 0);
			if (r < 0) {
				if (errno == EINTR || errno == ENOBUFS || errno == EAGAIN)
					continue;
				perror("xdp_scan: sendmmsg");
				stop = 1;
				break;
			}
			done += (unsigned)r;
		}
		pos += want;
		atomic_fetch_add(&s->sent, done);
	}
	close(fd);
	return NULL;
}

// ---- results -----------------------------------------------------------

struct reader {
	int map_fd;
	uint64_t *seen;          // bitmap over the scan space
	FILE *out;
	struct redis_out *rd;
	const char *prefix;
	const struct scan_space *space;
	uint64_t found;
};

static void
read_open_ports(struct reader *r)
{
	uint64_t key, next, *prev = NULL;
	char target[32], rkey[96];
	unsigned batch = 0;

	while (bpf_map_get_next_key(r->map_fd, prev, &next) == 0) {
		uint32_t ip = (uint32_t)(next >> 16);
		uint16_t port = (uint16_t)next;
		uint64_t idx = space_index(r->space, ip, port);
		key = next;
		prev = &key;
		if (idx == UINT64_MAX ||
		    (r->seen[idx >> 6] & (1ull << (idx & 63))))
			continue;
		r->seen[idx >> 6] |= 1ull << (idx & 63);
		struct in_addr a = { .s_addr = htonl(ip) };
		inet_ntop(AF_INET, &a, target, 16);
		snprintf(target + strlen(target), 16, ":%u", port);
		fprintf(r->out, "OPEN %s\n", target);
		r->found++;
		if (r->rd && r->rd->fd >= 0) {
			snprintf(rkey, sizeof(rkey), "%s:open", r->prefix);
			const char *argv[] = { "SADD", rkey, target };
			size_t lens[] = { 4, strlen(rkey), strlen(target) };
			redis_cmd(r->rd, 3, argv, lens);
			batch++;
		}
	}
	fflush(r->out);
	if (batch && redis_flush(r->rd) != 0) {
		fprintf(stderr, "xdp_scan: Redis write failed; file output only\n");
		redis_close(r->rd);
	}
}

static int
get_mac(const char *ifname, uint8_t mac[6])
{
	struct ifreq ifr = {0};
	int fd = socket(AF_INET, SOCK_DGRAM, 0), rc;
	if (fd < 0)
		return -1;
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
	rc = ioctl(fd, SIOCGIFHWADDR, &ifr);
	close(fd);
	if (rc < 0)
		return -1;
	memcpy(mac, ifr.ifr_hwaddr.sa_data, 6);
	return 0;
}

static int
parse_mac(const char *s, uint8_t mac[6])
{
	unsigned v[6];
	if (sscanf(s, "%x:%x:%x:%x:%x:%x", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) != 6)
		return -1;
	for (int i = 0; i < 6; i++)
		mac[i] = (uint8_t)v[i];
	return 0;
}

static void
usage(void)
{
	fprintf(stderr,
		"usage: xdp_scan --iface IF [--config probe.yaml] [--scan-addresses A-B|CIDR]\n"
		"       [--scan-ports P-Q] [--src-ip IP] [--dst-mac MAC] [--pps N]\n"
		"       [--threads N] [--randomize] [--evasive] [--cooldown SEC]\n"
		"       [--xdp-mode auto|native|skb] [--bpf-obj ebpf_program.o]\n"
		"       [-o FILE] [--redis HOST:PORT] [--redis-prefix P] [--key HEX]\n");
}

int
main(int argc, char **argv)
{
	struct cfg c = { .threads = 1 };
	struct scan_config yaml = { .n = 0 };
	static struct sender snd[MAX_THREADS];
	const char *iface = NULL, *addr = NULL, *ports = NULL, *src = NULL,
		   *mac = NULL, *obj_path = NULL, *out_path = NULL, *redis = NULL,
		   *prefix = "dpdkscan", *mode = "auto", *key_arg = NULL, *v;
	double cooldown = 5;
	int randomize = 0, ch;
	char self[4096];

	static struct option opts[] = {
		{"iface", 1, 0, 'I'}, {"config", 1, 0, 'c'}, {"scan-addresses", 1, 0, 'a'},
		{"scan-ports", 1, 0, 'p'}, {"src-ip", 1, 0, 'i'}, {"dst-mac", 1, 0, 'm'},
		{"pps", 1, 0, 'r'}, {"threads", 1, 0, 't'}, {"randomize", 0, 0, 'R'},
		{"evasive", 0, 0, 'E'}, {"cooldown", 1, 0, 'C'}, {"xdp-mode", 1, 0, 'X'},
		{"bpf-obj", 1, 0, 'b'}, {"output", 1, 0, 'o'}, {"redis", 1, 0, 'D'},
		{"redis-prefix", 1, 0, 'f'}, {"key", 1, 0, 'K'}, {"help", 0, 0, 'h'},
		{0, 0, 0, 0}
	};

	for (int i = 1; i + 1 < argc; i++)
		if (!strcmp(argv[i], "--config") && cfg_load(&yaml, argv[i + 1]) != 0) {
			fprintf(stderr, "cannot read %s\n", argv[i + 1]);
			return 1;
		}
	iface = cfg_get(&yaml, "nic.iface");
	addr = cfg_get(&yaml, "scan.addresses");
	ports = cfg_get(&yaml, "scan.ports");
	src = cfg_get(&yaml, "nic.src_ip");
	mac = cfg_get(&yaml, "nic.dst_mac");
	out_path = cfg_get(&yaml, "output.results");
	redis = cfg_get(&yaml, "output.redis");
	if ((v = cfg_get(&yaml, "output.redis_prefix")))
		prefix = v;
	if ((v = cfg_get(&yaml, "rate.pps")))
		c.pps = strtoull(v, NULL, 10);
	randomize = cfg_bool(cfg_get(&yaml, "scan.randomize"));
	c.evasive = cfg_bool(cfg_get(&yaml, "scan.evasive"));

	while ((ch = getopt_long(argc, argv, "o:h", opts, NULL)) != -1) {
		switch (ch) {
		case 'I': iface = optarg; break;
		case 'c': break;
		case 'a': addr = optarg; break;
		case 'p': ports = optarg; break;
		case 'i': src = optarg; break;
		case 'm': mac = optarg; break;
		case 'r': c.pps = strtoull(optarg, NULL, 10); break;
		case 't': c.threads = atoi(optarg); break;
		case 'R': randomize = 1; break;
		case 'E': c.evasive = 1; break;
		case 'C': cooldown = atof(optarg); break;
		case 'X': mode = optarg; break;
		case 'b': obj_path = optarg; break;
		case 'o': out_path = optarg; break;
		case 'D': redis = optarg; break;
		case 'f': prefix = optarg; break;
		case 'K': key_arg = optarg; break;
		default: usage(); return ch == 'h' ? 0 : 1;
		}
	}
	if (!iface || !addr || !ports || !src || !mac) {
		usage();
		fprintf(stderr, "need --iface, scan addresses/ports, --src-ip and --dst-mac "
			"(command line or --config)\n");
		return 1;
	}
	if (parse_ip_range(addr, &c.space.ip_start, &c.space.ip_end) ||
	    parse_port_range(ports, &c.space.port_start, &c.space.port_end) ||
	    parse_ipv4(src, &c.src_ip) || parse_mac(mac, c.dst_mac)) {
		fprintf(stderr, "bad address range, port range, --src-ip or --dst-mac\n");
		return 1;
	}
	if (c.threads < 1 || c.threads > MAX_THREADS) {
		fprintf(stderr, "--threads must be 1..%d\n", MAX_THREADS);
		return 1;
	}
	c.ifindex = (int)if_nametoindex(iface);
	if (!c.ifindex || get_mac(iface, c.src_mac)) {
		fprintf(stderr, "unknown interface %s\n", iface);
		return 1;
	}
	if (key_arg) {
		c.key = strtoull(key_arg, NULL, 16);
	} else {
		FILE *ur = fopen("/dev/urandom", "rb");
		if (!ur || fread(&c.key, sizeof(c.key), 1, ur) != 1) {
			fprintf(stderr, "cannot read /dev/urandom\n");
			return 1;
		}
		fclose(ur);
	}
	if (c.evasive)
		randomize = 1;
	uint64_t n = space_size(&c.space);
	if (n > (1ull << 34)) {
		fprintf(stderr, "scan space too large (%llu targets); split it\n",
			(unsigned long long)n);
		return 1;
	}
	perm_init(&c.perm, n, c.key, randomize);

	// ---- load and attach the XDP program ----
	if (!obj_path) {
		ssize_t l = readlink("/proc/self/exe", self, sizeof(self) - 32);
		if (l > 0) {
			self[l] = 0;
			strcpy(strrchr(self, '/') + 1, "ebpf_program.o");
			obj_path = self;
		} else {
			obj_path = "ebpf_program.o";
		}
	}
	struct bpf_object *obj = bpf_object__open_file(obj_path, NULL);
	if (!obj || bpf_object__load(obj)) {
		fprintf(stderr, "cannot load %s (run as root; build with make)\n", obj_path);
		return 1;
	}
	int prog_fd = bpf_program__fd(bpf_object__find_program_by_name(obj, "scan_rx"));
	int cfg_fd = bpf_object__find_map_fd_by_name(obj, "scan_cfg");
	int open_fd = bpf_object__find_map_fd_by_name(obj, "open_ports");
	int stats_fd = bpf_object__find_map_fd_by_name(obj, "stats");
	struct { uint64_t key; uint32_t ip, pad; } params = { c.key, c.src_ip, 0 };
	uint32_t zero = 0;
	if (bpf_map_update_elem(cfg_fd, &zero, &params, BPF_ANY)) {
		perror("xdp_scan: scan_cfg");
		return 1;
	}
	uint32_t flags = XDP_FLAGS_UPDATE_IF_NOEXIST;
	int rc = -1;
	if (strcmp(mode, "skb"))
		rc = bpf_xdp_attach(c.ifindex, prog_fd, flags | XDP_FLAGS_DRV_MODE, NULL);
	if (rc && strcmp(mode, "native"))
		rc = bpf_xdp_attach(c.ifindex, prog_fd, flags | XDP_FLAGS_SKB_MODE, NULL);
	else if (!rc)
		flags |= XDP_FLAGS_DRV_MODE;
	if (rc) {
		fprintf(stderr, "cannot attach XDP to %s (%s); another XDP program attached?\n",
			iface, strerror(-rc));
		return 1;
	}
	if (!(flags & XDP_FLAGS_DRV_MODE))
		flags |= XDP_FLAGS_SKB_MODE;
	fprintf(stderr, "xdp_scan: XDP attached to %s (%s mode); %llu targets, %d sender "
		"thread%s, %s order%s\n", iface,
		(flags & XDP_FLAGS_DRV_MODE) ? "native" : "generic",
		(unsigned long long)n, c.threads, c.threads > 1 ? "s" : "",
		randomize ? "randomised" : "sequential", c.evasive ? ", evasive" : "");

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);

	struct redis_out rds;
	struct reader rd = { .map_fd = open_fd, .out = stdout, .prefix = prefix,
			     .space = &c.space };
	rd.seen = calloc((n + 63) / 64, sizeof(uint64_t));
	if (out_path && !(rd.out = fopen(out_path, "w"))) {
		fprintf(stderr, "cannot open %s\n", out_path);
		stop = 1;
	}
	if (redis && *redis) {
		if (redis_open(&rds, redis) == 0)
			rd.rd = &rds;
		else
			fprintf(stderr, "xdp_scan: cannot connect to Redis at %s\n", redis);
	}

	// ---- send ----
	uint64_t t0 = now_ns();
	for (int i = 0; i < c.threads && !stop; i++) {
		snd[i].c = &c;
		snd[i].rng = c.key ^ (0x9e3779b97f4a7c15ull * (uint64_t)(i + 1));
		shard_bounds(n, (unsigned)i, (unsigned)c.threads, &snd[i].lo, &snd[i].hi);
		pthread_create(&snd[i].tid, NULL, sender_main, &snd[i]);
	}
	for (int i = 0; i < c.threads; i++) {
		if (snd[i].tid)
			pthread_join(snd[i].tid, NULL);
	}
	uint64_t sent = 0;
	for (int i = 0; i < c.threads; i++)
		sent += atomic_load(&snd[i].sent);
	double secs = (double)(now_ns() - t0) / 1e9;
	fprintf(stderr, "xdp_scan: %llu probes sent in %.2f s (%.0f pps)\n",
		(unsigned long long)sent, secs, secs > 0 ? sent / secs : 0);

	// ---- collect late replies, then read the map ----
	uint64_t end = now_ns() + (uint64_t)(cooldown * 1e9);
	while (!stop && now_ns() < end) {
		read_open_ports(&rd);
		usleep(200000);
	}
	read_open_ports(&rd);

	uint64_t st[4] = {0};
	for (uint32_t i = 0; i < 4; i++)
		bpf_map_lookup_elem(stats_fd, &i, &st[i]);
	fprintf(stderr, "xdp_scan: %llu open; XDP saw %llu pkts, %llu probe SYN-ACKs, "
		"%llu other SYN-ACKs ignored\n", (unsigned long long)rd.found,
		(unsigned long long)st[0], (unsigned long long)st[1],
		(unsigned long long)st[2]);

	bpf_xdp_detach(c.ifindex, flags & (XDP_FLAGS_DRV_MODE | XDP_FLAGS_SKB_MODE), NULL);
	bpf_object__close(obj);
	if (rd.rd && rd.rd->fd >= 0)
		redis_close(rd.rd);
	if (rd.out != stdout)
		fclose(rd.out);
	free(rd.seen);
	return 0;
}
