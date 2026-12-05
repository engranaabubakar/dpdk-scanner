/* SPDX-License-Identifier: MIT
 *
 * Stateless probe validation shared by the probe generator, the CPU receive
 * path and the GPU classifier.
 *
 * Every SYN probe carries ISN = probe_cookie(key, 4-tuple).  A genuine reply
 * acknowledges ISN + 1 (+ the request length once a banner request was sent),
 * so the receive side checks a reply without keeping per-probe state.  The key
 * is a per-scan secret shared by probe_gen and rcv_handle (--key).
 *
 * Plain C; also compiled by nvcc (gpu/, hence SCAN_HD) and clang -target bpf
 * (ebpf/).
 */
#ifndef SCAN_COOKIE_H
#define SCAN_COOKIE_H

#ifdef __bpf__
/* XDP build (ebpf/): no libc headers; use the kernel's fixed-width types. */
#include <linux/types.h>
typedef __u8 uint8_t;
typedef __u16 uint16_t;
typedef __u32 uint32_t;
typedef __u64 uint64_t;
#else
#include <stdint.h>
#endif

#ifdef __CUDACC__
#define SCAN_HD __host__ __device__ static inline
#else
#define SCAN_HD static inline
#endif

/* splitmix64 finaliser: a fast 64-bit bijective mixer. */
SCAN_HD uint64_t
scan_mix64(uint64_t x)
{
	x ^= x >> 30;
	x *= 0xbf58476d1ce4e5b9ULL;
	x ^= x >> 27;
	x *= 0x94d049bb133111ebULL;
	x ^= x >> 31;
	return x;
}

/* All addresses and ports in host byte order.  "scanner" = our side. */
SCAN_HD uint32_t
probe_cookie(uint64_t key, uint32_t scanner_ip, uint32_t target_ip,
	     uint16_t scanner_port, uint16_t target_port)
{
	uint64_t a = ((uint64_t)target_ip << 32) | scanner_ip;
	uint64_t b = ((uint64_t)target_port << 16) | scanner_port;
	return (uint32_t)scan_mix64(key ^ scan_mix64(a ^ scan_mix64(b + key)));
}

/* Protocol-specific probes.  Client-first protocols get a
 * request after the handshake; server-first protocols (SSH, FTP, SMTP, POP3,
 * IMAP, MySQL, ...) just get the ACK and send their banner themselves. */
#define HTTP_PROBE "GET / HTTP/1.0\r\n\r\n"
#define HTTP_PROBE_LEN 18u

SCAN_HD uint32_t
probe_request_len(uint16_t target_port)
{
	switch (target_port) {
	case 80: case 8000: case 8008: case 8080: case 8888:
		return HTTP_PROBE_LEN;
	default:
		return 0;
	}
}

#endif
