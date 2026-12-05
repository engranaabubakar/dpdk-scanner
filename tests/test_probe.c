/* SPDX-License-Identifier: MIT
 *
 * Unit test for the SYN probe layout produced by build_syn_raw() (src/probe_gen.c).
 * Links only the standalone DPDK headers (byte order + checksum helpers); no EAL
 * init, no NIC.  Writes the crafted frame to a pcap so it can also be parsed by
 * scapy (tests/check_pcap.py) for an independent check.
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>

#include <rte_ether.h>
#include <rte_ip.h>
#include <rte_tcp.h>

#define PROBE_LEN (sizeof(struct rte_ether_hdr) + sizeof(struct rte_ipv4_hdr) + \
		   sizeof(struct rte_tcp_hdr))

void build_syn_raw(uint8_t *buf, const struct rte_ether_addr *dst_mac,
		   const struct rte_ether_addr *src_mac,
		   uint32_t dst_ip, uint16_t dst_port, uint32_t src_ip,
		   int hw_cksum);
uint32_t build_syn_ex(uint8_t *buf, const struct rte_ether_addr *dst_mac,
		      const struct rte_ether_addr *src_mac,
		      uint32_t dst_ip, uint16_t dst_port, uint32_t src_ip,
		      uint16_t src_port, uint32_t seq, int hw_cksum, int evasive);

static int fails;
#define CHECK(cond, msg) do { \
	if (!(cond)) { printf("FAIL: %s\n", msg); fails++; } \
	else printf("ok: %s\n", msg); } while (0)

/* Minimal pcap writer so scapy can read the frame back. */
static void write_pcap(const char *path, const uint8_t *pkt, uint32_t len)
{
	FILE *f = fopen(path, "wb");
	if (!f) return;
	uint32_t gh[6] = {0xa1b2c3d4, 0x00040002, 0, 0, 65535, 1 /* LINKTYPE_ETHERNET */};
	fwrite(gh, sizeof(gh), 1, f);
	uint32_t rh[4] = {(uint32_t)time(NULL), 0, len, len};
	fwrite(rh, sizeof(rh), 1, f);
	fwrite(pkt, len, 1, f);
	fclose(f);
}

int main(int argc, char **argv)
{
	uint8_t buf[256] = {0};
	struct rte_ether_addr dst = {{0x02,0,0,0,0,0x01}};
	struct rte_ether_addr src = {{0x02,0,0,0,0,0x02}};
	uint32_t dst_ip = RTE_IPV4(192, 0, 2, 7);   /* TEST-NET-1 (RFC 5737) */
	uint32_t src_ip = RTE_IPV4(10, 0, 0, 1);
	uint16_t dst_port = 443;

	build_syn_raw(buf, &dst, &src, dst_ip, dst_port, src_ip, 0);

	struct rte_ether_hdr *eth = (void *)buf;
	struct rte_ipv4_hdr *ip = (void *)(eth + 1);
	struct rte_tcp_hdr *tcp = (void *)(ip + 1);

	CHECK(eth->ether_type == rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4), "ethertype IPv4");
	CHECK(memcmp(&eth->dst_addr, &dst, 6) == 0, "dst MAC set");
	CHECK(ip->next_proto_id == IPPROTO_TCP, "IP proto TCP");
	CHECK(rte_be_to_cpu_32(ip->dst_addr) == dst_ip, "IP dst = target");
	CHECK(rte_be_to_cpu_16(ip->total_length) == PROBE_LEN - sizeof(*eth), "IP total_length");

	/* IPv4 header checksum must verify to zero over the header. */
	uint16_t w[sizeof(*ip) / 2];
	memcpy(w, ip, sizeof(*ip));
	uint32_t s = 0;
	for (unsigned i = 0; i < sizeof(*ip) / 2; i++) s += w[i];
	while (s >> 16) s = (s & 0xffff) + (s >> 16);
	CHECK((uint16_t)~s == 0, "IPv4 header checksum valid");

	CHECK((tcp->tcp_flags & RTE_TCP_SYN_FLAG) != 0, "TCP SYN flag set");
	CHECK((tcp->tcp_flags & RTE_TCP_ACK_FLAG) == 0, "TCP ACK flag clear (SYN scan)");
	CHECK(rte_be_to_cpu_16(tcp->dst_port) == dst_port, "TCP dst port = target");
	CHECK(rte_be_to_cpu_16(tcp->src_port) >= 1024, "TCP src port ephemeral");
	CHECK(rte_ipv4_udptcp_cksum_verify(ip, tcp) == 0, "TCP checksum valid");

	if (argc > 1)
		write_pcap(argv[1], buf, PROBE_LEN);

	/* SmartNIC offload path: IP checksum must be zeroed and the TCP field must
	 * hold the pseudo-header checksum (the NIC completes both on TX). */
	uint8_t hb[256] = {0};
	build_syn_raw(hb, &dst, &src, dst_ip, dst_port, src_ip, 1);
	struct rte_ipv4_hdr *hip = (void *)((struct rte_ether_hdr *)hb + 1);
	struct rte_tcp_hdr *htcp = (void *)(hip + 1);
	CHECK(hip->hdr_checksum == 0, "offload: IP checksum left to NIC (0)");
	CHECK(htcp->cksum == rte_ipv4_phdr_cksum(hip, RTE_MBUF_F_TX_TCP_CKSUM),
	      "offload: TCP pseudo-header checksum set for NIC");

	/* Cookie ISN and evasive (OS-like) SYN, Sections 4.7 / 4.4. */
	uint8_t eb[256] = {0};
	uint32_t elen = build_syn_ex(eb, &dst, &src, dst_ip, dst_port, src_ip,
				     40000, 0xdeadbeef, 0, 1);
	struct rte_ipv4_hdr *eip = (void *)((struct rte_ether_hdr *)eb + 1);
	struct rte_tcp_hdr *etcp = (void *)(eip + 1);
	const uint8_t *opt = (const uint8_t *)(etcp + 1);
	CHECK(elen == PROBE_LEN + 20, "evasive: 20 B of TCP options");
	CHECK((etcp->data_off >> 4) == 10, "evasive: TCP data offset 10 words");
	CHECK(rte_be_to_cpu_16(eip->total_length) == elen - sizeof(struct rte_ether_hdr),
	      "evasive: IP total_length covers options");
	CHECK(opt[0] == 2 && opt[1] == 4 && opt[4] == 4 && opt[6] == 8 && opt[17] == 3,
	      "evasive: MSS, SACK-permitted, timestamps, wscale present");
	CHECK(eip->time_to_live == 64 || eip->time_to_live == 128, "evasive: OS-like TTL");
	CHECK(rte_be_to_cpu_16(eip->fragment_offset) == RTE_IPV4_HDR_DF_FLAG, "evasive: DF set");
	CHECK(rte_ipv4_udptcp_cksum_verify(eip, etcp) == 0, "evasive: TCP checksum valid");
	CHECK(rte_be_to_cpu_32(etcp->sent_seq) == 0xdeadbeef &&
	      rte_be_to_cpu_16(etcp->src_port) == 40000, "ISN and source port as given");

	printf("%s (%d failures)\n", fails ? "TESTS FAILED" : "ALL TESTS PASSED", fails);
	return fails ? 1 : 0;
}
