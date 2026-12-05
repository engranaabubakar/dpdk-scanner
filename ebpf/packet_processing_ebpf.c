// SPDX-License-Identifier: GPL-2.0
//
// XDP in-kernel receive path for the scanner.
//
// Records open ports at the earliest point in the stack, so the user-space
// collector reads a map instead of every packet.  Like the DPDK receive path
// (src/classify.h) a SYN-ACK only counts if it is addressed to the
// scanner and acknowledges the keyed probe cookie, so normal traffic is never
// reported; each open (ip, port) appears once in open_ports.  The scan key and
// scanner address are written to scan_cfg before the scan:
//   bpftool map update name scan_cfg key hex 00 00 00 00 value hex <KEY LE 8B> <IP LE 4B> 00 00 00 00
//
// Build:  clang -O2 -g -target bpf -c packet_processing_ebpf.c -o ebpf_program.o
// Load:   sudo ip link set dev <iface> xdp obj ebpf_program.o sec xdp

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "../src/cookie.h"

/* Scan parameters, set from user space: the per-scan cookie key (same --key
 * as probe_gen) and the scanner address in host byte order. */
struct scan_params {
	__u64 key;
	__u32 scanner_ip;
	__u32 pad;
};
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct scan_params);
} scan_cfg SEC(".maps");

/* Open ports: key = (target IPv4 << 16) | port, host order; value = number of
 * valid SYN-ACKs seen (> 1 means retransmissions). */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1 << 20);
	__type(key, __u64);
	__type(value, __u64);
} open_ports SEC(".maps");

/* Tallies: 0 = total pkts, 1 = valid SYN-ACKs (open), 2 = SYN-ACKs that are
 * not replies to our probes (normal traffic), 3 = scan_cfg not set. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

static __always_inline void bump(__u32 idx)
{
	__u64 *v = bpf_map_lookup_elem(&stats, &idx);
	if (v)
		__sync_fetch_and_add(v, 1);
}

SEC("xdp")
int scan_rx(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;

	bump(0);

	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end)
		return XDP_PASS;
	if (eth->h_proto != bpf_htons(ETH_P_IP))
		return XDP_PASS;

	struct iphdr *ip = (void *)(eth + 1);
	if ((void *)(ip + 1) > data_end)
		return XDP_PASS;
	if (ip->protocol != IPPROTO_TCP)
		return XDP_PASS;

	__u32 ihl = ip->ihl * 4;
	if (ihl < sizeof(*ip))
		return XDP_PASS;
	struct tcphdr *tcp = (void *)ip + ihl;
	if ((void *)(tcp + 1) > data_end)
		return XDP_PASS;

	if (!(tcp->syn && tcp->ack))
		return XDP_PASS;

	__u32 zero = 0;
	struct scan_params *cfg = bpf_map_lookup_elem(&scan_cfg, &zero);
	if (!cfg || (!cfg->key && !cfg->scanner_ip)) {
		bump(3);
		return XDP_PASS;
	}
	__u32 target = bpf_ntohl(ip->saddr);
	__u16 tport = bpf_ntohs(tcp->source);
	__u32 cookie = probe_cookie(cfg->key, cfg->scanner_ip, target,
				    bpf_ntohs(tcp->dest), tport);
	if (bpf_ntohl(ip->daddr) != cfg->scanner_ip ||
	    bpf_ntohl(tcp->ack_seq) != cookie + 1) {
		bump(2);
		return XDP_PASS;
	}

	/* Open port: a SYN-ACK acknowledging our probe. */
	__u64 k = ((__u64)target << 16) | tport;
	__u64 init = 1, *cur = bpf_map_lookup_elem(&open_ports, &k);
	if (cur)
		__sync_fetch_and_add(cur, 1);
	else
		bpf_map_update_elem(&open_ports, &k, &init, BPF_NOEXIST);
	bump(1);

	/* Let the stack keep the packet; the scanner only observes. */
	return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
