/* SPDX-License-Identifier: MIT
 *
 * Response classification shared by the CPU receive path (src/rcv_handle.c)
 * and the GPU batch classifier (gpu/synack_scan.cu).
 *
 * A frame counts as a probe response only if it is addressed to the scanner
 * and its acknowledgement number matches the keyed probe cookie, so normal
 * forwarded traffic (including other SYN-ACKs) is never reported.
 */
#ifndef SCAN_CLASSIFY_H
#define SCAN_CLASSIFY_H

#include <stdint.h>
#include "cookie.h"

#define SCAN_NONE   0   /* not a response to one of our probes          */
#define SCAN_OPEN   1   /* SYN-ACK acknowledging our cookie: port open  */
#define SCAN_CLOSED 2   /* RST acknowledging our cookie: port closed    */
#define SCAN_DATA   3   /* payload on an open probe connection (banner) */

struct scan_verdict {
	uint32_t target_ip;      /* host order */
	uint16_t target_port;
	uint16_t scanner_port;
	uint32_t their_seq;      /* target's sequence number */
	uint32_t their_ack;      /* target's acknowledgement number */
	uint16_t payload_off;    /* from frame start */
	uint16_t payload_len;
	uint8_t  kind;
	uint8_t  pad[3];
};

SCAN_HD uint16_t scan_rd16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
SCAN_HD uint32_t scan_rd32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | p[3];
}

/* Classify one Ethernet frame of len bytes.  scanner_ip in host order. */
SCAN_HD int
scan_classify_frame(const uint8_t *p, uint32_t len, uint64_t key,
		    uint32_t scanner_ip, struct scan_verdict *v)
{
	const uint8_t *ip, *tcp;
	uint32_t ihl, doff, ip_len, cookie, flags, ack;

	v->kind = SCAN_NONE;
	if (len < 14 + 20 + 20 || scan_rd16(p + 12) != 0x0800)
		return SCAN_NONE;
	ip = p + 14;
	ihl = (ip[0] & 0x0fu) * 4;
	if ((ip[0] >> 4) != 4 || ihl < 20 || ip[9] != 6 /* TCP */ ||
	    14 + ihl + 20 > len)
		return SCAN_NONE;
	if (scan_rd32(ip + 16) != scanner_ip)
		return SCAN_NONE;
	tcp = ip + ihl;
	doff = (tcp[12] >> 4) * 4u;
	ip_len = scan_rd16(ip + 2);
	if (doff < 20 || ip_len < ihl + doff || 14 + ip_len > len)
		return SCAN_NONE;

	v->target_ip = scan_rd32(ip + 12);
	v->target_port = scan_rd16(tcp);
	v->scanner_port = scan_rd16(tcp + 2);
	v->their_seq = scan_rd32(tcp + 4);
	v->their_ack = ack = scan_rd32(tcp + 8);
	v->payload_off = (uint16_t)(14 + ihl + doff);
	v->payload_len = (uint16_t)(ip_len - ihl - doff);
	flags = tcp[13];
	cookie = probe_cookie(key, scanner_ip, v->target_ip, v->scanner_port,
			      v->target_port);

	if ((flags & 0x12) == 0x12) {                    /* SYN + ACK */
		if (ack == cookie + 1)
			v->kind = SCAN_OPEN;
	} else if (flags & 0x04) {                       /* RST */
		if ((flags & 0x10) && ack == cookie + 1)
			v->kind = SCAN_CLOSED;
	} else if ((flags & 0x10) && v->payload_len) {   /* ACK + data */
		/* the target may or may not have acknowledged our request yet */
		if (ack - (cookie + 1) <= probe_request_len(v->target_port))
			v->kind = SCAN_DATA;
	}
	return v->kind;
}

#endif
