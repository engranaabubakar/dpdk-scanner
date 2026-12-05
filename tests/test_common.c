/* SPDX-License-Identifier: MIT
 *
 * Unit tests for src/scan_common.h and src/classify.h: scan-space parsing,
 * the duplicate-free permutation and its sharding, the
 * probe cookie / response classifier, the YAML reader and banner classification.  No EAL, no NIC.
 * Usage: test_common [config/probe.yaml]
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <rte_ether.h>
#include <rte_ip.h>
#include <rte_tcp.h>

#include "../src/scan_common.h"
#include "../src/classify.h"

static int fails;
#define CHECK(cond, msg) do { \
	if (!(cond)) { printf("FAIL: %s\n", msg); fails++; } \
	else printf("ok: %s\n", msg); } while (0)

/* Every position of [0, n) maps to a distinct index in [0, n), and the shards
 * of nw workers cover [0, n) exactly once. */
static int
perm_is_bijection(uint64_t n, unsigned nw, int randomize)
{
	struct scan_perm p;
	uint8_t *hit = calloc(n, 1);
	int ok = 1;
	perm_init(&p, n, 0x1234abcd5678ef01ULL, randomize);
	for (unsigned w = 0; w < nw; w++) {
		uint64_t lo, hi;
		shard_bounds(n, w, nw, &lo, &hi);
		for (uint64_t i = lo; i < hi; i++) {
			uint64_t x = perm_at(&p, i);
			if (x >= n || hit[x]++)
				ok = 0;
		}
	}
	for (uint64_t i = 0; i < n; i++)
		if (hit[i] != 1)
			ok = 0;
	free(hit);
	return ok;
}

/* Build a reply frame from target to scanner. */
static uint32_t
mk_reply(uint8_t *buf, uint32_t target_ip, uint16_t tport, uint32_t scanner_ip,
	 uint16_t sport, uint8_t flags, uint32_t seq, uint32_t ack,
	 const char *payload)
{
	struct rte_ether_hdr *eth = (void *)buf;
	struct rte_ipv4_hdr *ip = (void *)(eth + 1);
	struct rte_tcp_hdr *tcp = (void *)(ip + 1);
	uint32_t plen = payload ? (uint32_t)strlen(payload) : 0;
	memset(buf, 0, 256);
	eth->ether_type = rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4);
	ip->version_ihl = RTE_IPV4_VHL_DEF;
	ip->next_proto_id = IPPROTO_TCP;
	ip->total_length = rte_cpu_to_be_16(40 + plen);
	ip->src_addr = rte_cpu_to_be_32(target_ip);
	ip->dst_addr = rte_cpu_to_be_32(scanner_ip);
	tcp->src_port = rte_cpu_to_be_16(tport);
	tcp->dst_port = rte_cpu_to_be_16(sport);
	tcp->sent_seq = rte_cpu_to_be_32(seq);
	tcp->recv_ack = rte_cpu_to_be_32(ack);
	tcp->data_off = 5 << 4;
	tcp->tcp_flags = flags;
	if (plen)
		memcpy(tcp + 1, payload, plen);
	return 54 + plen;
}

int
main(int argc, char **argv)
{
	uint32_t lo, hi;
	uint16_t plo, phi;

	/* ---- parsing ---- */
	CHECK(parse_ip_range("10.0.0.1-10.0.15.254", &lo, &hi) == 0 &&
	      lo == RTE_IPV4(10, 0, 0, 1) && hi == RTE_IPV4(10, 0, 15, 254), "range A-B");
	CHECK(parse_ip_range("192.0.2.77/24", &lo, &hi) == 0 &&
	      lo == RTE_IPV4(192, 0, 2, 0) && hi == RTE_IPV4(192, 0, 2, 255), "range CIDR /24");
	CHECK(parse_ip_range("192.0.2.9", &lo, &hi) == 0 && lo == hi, "range single host");
	CHECK(parse_ip_range("10.0.0.9-10.0.0.1", &lo, &hi) != 0, "range reversed rejected");
	CHECK(parse_port_range("1-1024", &plo, &phi) == 0 && plo == 1 && phi == 1024, "ports P-Q");
	CHECK(parse_port_range("0-10", &plo, &phi) != 0, "port 0 rejected");

	/* ---- scan space and permutation ---- */
	struct scan_space s = { RTE_IPV4(10, 0, 0, 1), RTE_IPV4(10, 0, 0, 3), 22, 25 };
	uint32_t ip; uint16_t port;
	CHECK(space_size(&s) == 12, "space size 3 hosts x 4 ports");
	space_target(&s, 5, &ip, &port);
	CHECK(ip == RTE_IPV4(10, 0, 0, 2) && port == 23, "index -> target");
	CHECK(space_index(&s, ip, port) == 5, "target -> index");
	CHECK(space_index(&s, RTE_IPV4(10, 0, 0, 4), 22) == UINT64_MAX, "outside space");

	CHECK(perm_is_bijection(1, 1, 1), "permutation n=1");
	CHECK(perm_is_bijection(12, 3, 1), "permutation n=12, 3 shards");
	CHECK(perm_is_bijection(1000003, 7, 1), "permutation n=1000003, 7 shards: no dup/omission");
	CHECK(perm_is_bijection(4096 * 254 + 1, 8, 1), "permutation n=1040385, 8 shards");
	CHECK(perm_is_bijection(100000, 4, 0), "sequential order, 4 shards");
	{
		struct scan_perm p;
		uint64_t moved = 0;
		perm_init(&p, 1000003, 42, 1);
		for (uint64_t i = 0; i < 1000; i++)
			moved += perm_at(&p, i) != i;
		CHECK(moved > 990, "randomised order differs from sequential");
	}

	/* ---- cookie / classifier ---- */
	uint8_t f[256];
	struct scan_verdict v;
	const uint64_t key = 0xfeedfacecafebeefULL;
	const uint32_t me = RTE_IPV4(10, 0, 0, 1), tgt = RTE_IPV4(192, 0, 2, 7);
	uint32_t ck = probe_cookie(key, me, tgt, 40000, 22), n;

	n = mk_reply(f, tgt, 22, me, 40000, RTE_TCP_SYN_FLAG | RTE_TCP_ACK_FLAG, 777, ck + 1, NULL);
	CHECK(scan_classify_frame(f, n, key, me, &v) == SCAN_OPEN &&
	      v.target_ip == tgt && v.target_port == 22 && v.their_seq == 777,
	      "SYN-ACK acking the cookie = open");
	n = mk_reply(f, tgt, 22, me, 40000, RTE_TCP_SYN_FLAG | RTE_TCP_ACK_FLAG, 777, ck + 2, NULL);
	CHECK(scan_classify_frame(f, n, key, me, &v) == SCAN_NONE,
	      "SYN-ACK with a foreign ack (normal traffic) rejected");
	n = mk_reply(f, tgt, 22, RTE_IPV4(10, 0, 0, 2), 40000,
		     RTE_TCP_SYN_FLAG | RTE_TCP_ACK_FLAG, 777, ck + 1, NULL);
	CHECK(scan_classify_frame(f, n, key, me, &v) == SCAN_NONE,
	      "SYN-ACK to another address rejected");
	n = mk_reply(f, tgt, 22, me, 40000, RTE_TCP_SYN_FLAG | RTE_TCP_ACK_FLAG, 777, ck + 1, NULL);
	CHECK(scan_classify_frame(f, n, key ^ 1, me, &v) == SCAN_NONE,
	      "SYN-ACK checked against a different scan key rejected");
	n = mk_reply(f, tgt, 23, me, 40001, RTE_TCP_RST_FLAG | RTE_TCP_ACK_FLAG, 0,
		     probe_cookie(key, me, tgt, 40001, 23) + 1, NULL);
	CHECK(scan_classify_frame(f, n, key, me, &v) == SCAN_CLOSED, "RST-ACK = closed");
	n = mk_reply(f, tgt, 22, me, 40000, RTE_TCP_ACK_FLAG | RTE_TCP_PSH_FLAG, 778, ck + 1,
		     "SSH-2.0-OpenSSH_9.6\r\n");
	CHECK(scan_classify_frame(f, n, key, me, &v) == SCAN_DATA && v.payload_len == 21 &&
	      v.payload_off == 54, "banner segment on a probe connection");
	{
		uint32_t c80 = probe_cookie(key, me, tgt, 40002, 80);
		n = mk_reply(f, tgt, 80, me, 40002, RTE_TCP_ACK_FLAG | RTE_TCP_PSH_FLAG, 1,
			     c80 + 1 + HTTP_PROBE_LEN, "HTTP/1.1 200 OK\r\n");
		CHECK(scan_classify_frame(f, n, key, me, &v) == SCAN_DATA,
		      "HTTP reply acking our request accepted");
		n = mk_reply(f, tgt, 80, me, 40002, RTE_TCP_ACK_FLAG | RTE_TCP_PSH_FLAG, 1,
			     c80 + 2 + HTTP_PROBE_LEN, "HTTP/1.1 200 OK\r\n");
		CHECK(scan_classify_frame(f, n, key, me, &v) == SCAN_NONE,
		      "data acking beyond our request rejected");
	}
	CHECK(scan_classify_frame(f, 30, key, me, &v) == SCAN_NONE, "truncated frame rejected");

	/* ---- banners ---- */
#define B(str, port) classify_banner((const uint8_t *)(str), (uint32_t)strlen(str), port)
	CHECK(!strcmp(B("SSH-2.0-OpenSSH_9.6", 22), "ssh"), "banner ssh");
	CHECK(!strcmp(B("220 ProFTPD Server ready", 21), "ftp"), "banner ftp");
	CHECK(!strcmp(B("220 mx.example ESMTP Postfix", 25), "smtp"), "banner smtp");
	CHECK(!strcmp(B("HTTP/1.1 200 OK", 80), "http"), "banner http");
	CHECK(!strcmp(B("+OK Dovecot ready.", 110), "pop3"), "banner pop3");
	CHECK(!strcmp(B("* OK IMAP4rev1", 143), "imap"), "banner imap");
	CHECK(!strcmp(B("hello", 9999), "unknown"), "banner unknown");

	/* ---- YAML config ---- */
	if (argc > 1) {
		struct scan_config c;
		CHECK(cfg_load(&c, argv[1]) == 0, "config/probe.yaml loads");
		CHECK(cfg_get(&c, "scan.addresses") &&
		      !strcmp(cfg_get(&c, "scan.addresses"), "10.0.0.1-10.0.15.254"),
		      "scan.addresses (quotes and comments stripped)");
		CHECK(cfg_get(&c, "rate.pps") && !strcmp(cfg_get(&c, "rate.pps"), "1000000"),
		      "rate.pps");
		CHECK(cfg_get(&c, "nic.src_ip") != NULL, "nic.src_ip present");
		CHECK(cfg_get(&c, "output.redis") && !*cfg_get(&c, "output.redis"),
		      "output.redis empty string");
		CHECK(!cfg_bool(cfg_get(&c, "probes.banners")), "probes.banners false");
		CHECK(cfg_get(&c, "no.such") == NULL, "missing key -> NULL");
	}

	printf("%s (%d failures)\n", fails ? "TESTS FAILED" : "ALL TESTS PASSED", fails);
	return fails ? 1 : 0;
}
