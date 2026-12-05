/* SPDX-License-Identifier: MIT
 *
 * Test of the XDP receive path (ebpf/packet_processing_ebpf.c) with the
 * kernel's BPF_PROG_TEST_RUN: the program is loaded but never attached to an
 * interface.  Checks that only SYN-ACKs acknowledging the probe cookie and
 * addressed to the scanner are recorded, once per (ip, port).
 * Build: cc -O2 -I/usr/include tests/test_xdp.c -lbpf -o test_xdp
 * Run:   sudo ./test_xdp ebpf/ebpf_program.o          (needs CAP_BPF)
 */
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "../src/cookie.h"

static int fails;
#define CHECK(cond, msg) do { \
	if (!(cond)) { printf("FAIL: %s\n", msg); fails++; } \
	else printf("ok: %s\n", msg); } while (0)

static int
frame(unsigned char *b, uint32_t src, uint32_t dst, uint16_t sport,
      uint16_t dport, int syn, int ack_flag, uint32_t ack)
{
	struct ethhdr *e = (void *)b;
	struct iphdr *ip = (void *)(e + 1);
	struct tcphdr *t = (void *)(ip + 1);
	memset(b, 0, 64);
	e->h_proto = htons(ETH_P_IP);
	ip->version = 4; ip->ihl = 5; ip->protocol = IPPROTO_TCP;
	ip->tot_len = htons(40);
	ip->saddr = htonl(src); ip->daddr = htonl(dst);
	t->source = htons(sport); t->dest = htons(dport);
	t->syn = syn; t->ack = ack_flag; t->doff = 5;
	t->ack_seq = htonl(ack);
	return 64;
}

int
main(int argc, char **argv)
{
	const uint64_t key = 0x0123456789abcdefULL;
	const uint32_t me = 0x0a000001, tgt = 0xc0000207;   /* 10.0.0.1, 192.0.2.7 */
	unsigned char pkt[64];
	struct bpf_object *obj = bpf_object__open_file(argc > 1 ? argv[1] : "ebpf/ebpf_program.o", NULL);
	if (!obj || bpf_object__load(obj)) {
		printf("FAIL: load (needs root / CAP_BPF)\n");
		return 1;
	}
	int prog = bpf_program__fd(bpf_object__find_program_by_name(obj, "scan_rx"));
	int cfg = bpf_object__find_map_fd_by_name(obj, "scan_cfg");
	int open_m = bpf_object__find_map_fd_by_name(obj, "open_ports");
	int stats = bpf_object__find_map_fd_by_name(obj, "stats");

#define RUN(...) do { \
	LIBBPF_OPTS(bpf_test_run_opts, o, .data_in = pkt, \
		    .data_size_in = (uint32_t)frame(pkt, __VA_ARGS__)); \
	bpf_prog_test_run_opts(prog, &o); \
	CHECK(o.retval == 2 /* XDP_PASS */, "frame passed to the stack"); } while (0)

	/* not configured yet: nothing recorded */
	uint32_t ck = probe_cookie(key, me, tgt, 40000, 22);
	RUN(tgt, me, 22, 40000, 1, 1, ck + 1);

	struct { uint64_t key; uint32_t ip, pad; } p = { key, me, 0 };
	uint32_t zero = 0;
	bpf_map_update_elem(cfg, &zero, &p, BPF_ANY);

	RUN(tgt, me, 22, 40000, 1, 1, ck + 1);          /* valid */
	RUN(tgt, me, 22, 40000, 1, 1, ck + 1);          /* retransmission */
	RUN(tgt, me, 80, 40000, 1, 1, 12345);           /* foreign ack */
	RUN(tgt, 0x0a000002, 22, 40000, 1, 1, ck + 1);  /* other address */
	RUN(tgt, me, 23, 40001, 0, 1, probe_cookie(key, me, tgt, 40001, 23) + 1); /* not SYN-ACK */

	uint64_t k = ((uint64_t)tgt << 16) | 22, v = 0, n = 0, cnt[4] = {0};
	CHECK(bpf_map_lookup_elem(open_m, &k, &v) == 0 && v == 2,
	      "open 192.0.2.7:22 recorded once (2 replies)");
	uint64_t cur = 0, next;
	void *prev = NULL;
	while (bpf_map_get_next_key(open_m, prev, &next) == 0) {
		n++; cur = next; prev = &cur;
	}
	CHECK(n == 1, "no other open port recorded (normal traffic ignored)");
	for (uint32_t i = 0; i < 4; i++)
		bpf_map_lookup_elem(stats, &i, &cnt[i]);
	CHECK(cnt[0] == 6 && cnt[1] == 2 && cnt[2] == 2 && cnt[3] == 1,
	      "stats: 6 pkts, 2 valid, 2 foreign SYN-ACKs, 1 before config");

	bpf_object__close(obj);
	printf("%s (%d failures)\n", fails ? "TESTS FAILED" : "ALL TESTS PASSED", fails);
	return fails ? 1 : 0;
}
