/* SPDX-License-Identifier: MIT
 *
 * Test for the GPU batch classifier (gpu/synack_scan.cu).  Builds a synthetic
 * batch of frames with known ground truth (SYN-ACK = open, plus SYN-only, UDP
 * and non-IP negatives), runs it on the GPU, and compares every result against
 * a CPU reference.  No NIC, no EAL.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include <arpa/inet.h>

#include "../gpu/synack_scan.h"

#define MAXP   4096
#define FRAME  60

static uint8_t pool[MAXP * FRAME];
static uint32_t off[MAXP], len[MAXP];
static int expect_open[MAXP];
static uint32_t expect_ip[MAXP];
static uint16_t expect_port[MAXP];
static int np, used;

/* kind: 0 SYN-ACK (open), 1 SYN only, 2 UDP, 3 non-IP (ARP-like). */
static void add_frame(int kind, uint32_t src_ip, uint16_t src_port)
{
	uint8_t *p = pool + used;
	memset(p, 0, FRAME);
	off[np] = used;
	len[np] = FRAME;

	p[0] = 0x02; p[6] = 0x02;                  /* MACs */
	if (kind == 3) {
		p[12] = 0x08; p[13] = 0x06;        /* ethertype ARP */
		expect_open[np] = 0;
		used += FRAME; np++;
		return;
	}
	p[12] = 0x08; p[13] = 0x00;                /* ethertype IPv4 */
	uint8_t *ip = p + 14;
	ip[0] = 0x45;                              /* v4, ihl 5 */
	ip[9] = (kind == 2) ? 17 : 6;              /* UDP or TCP */
	uint32_t s = htonl(src_ip);
	memcpy(ip + 12, &s, 4);                    /* src addr */
	uint8_t *l4 = ip + 20;
	uint16_t sp = htons(src_port);
	memcpy(l4 + 0, &sp, 2);                    /* src port */
	if (kind == 0) {
		l4[13] = 0x12;                     /* SYN|ACK */
		expect_open[np] = 1;
		expect_ip[np] = src_ip;
		expect_port[np] = src_port;
	} else if (kind == 1) {
		l4[13] = 0x02;                     /* SYN only */
		expect_open[np] = 0;
	} else {
		expect_open[np] = 0;               /* UDP */
	}
	used += FRAME; np++;
}

int main(void)
{
	srand(1);
	int want_open = 0;
	for (int i = 0; i < 1000; i++) {
		int kind = rand() % 4;
		uint32_t ip = 0x0a000000u | (uint32_t)(rand() & 0xffff);
		uint16_t port = (uint16_t)(1 + (rand() % 1024));
		add_frame(kind, ip, port);
		if (kind == 0)
			want_open++;
	}

	scan_result *res = calloc(np, sizeof(*res));
	if (gpu_scan_batch(pool, used, off, len, np, res) != 0) {
		printf("GPU TEST FAILED: gpu_scan_batch error\n");
		return 1;
	}

	int fails = 0, got_open = 0;
	for (int i = 0; i < np; i++) {
		if (res[i].open != expect_open[i]) {
			if (fails < 5)
				printf("FAIL frame %d: open %d != expected %d\n",
				       i, res[i].open, expect_open[i]);
			fails++;
			continue;
		}
		if (res[i].open) {
			got_open++;
			if (res[i].src_ip != expect_ip[i] ||
			    res[i].src_port != expect_port[i]) {
				if (fails < 5)
					printf("FAIL frame %d: extracted %08x:%u != %08x:%u\n",
					       i, res[i].src_ip, res[i].src_port,
					       expect_ip[i], expect_port[i]);
				fails++;
			}
		}
	}
	free(res);

	printf("frames=%d open(expected)=%d open(gpu)=%d mismatches=%d\n",
	       np, want_open, got_open, fails);

	/* Throughput: one large batch, best of 5 (includes H2D+kernel+D2H). */
	int bn = 1 << 18;                       /* 262144 frames */
	uint32_t fl = FRAME;
	uint8_t *bp = malloc((size_t)bn * fl);
	uint32_t *bo = malloc(bn * sizeof(uint32_t));
	uint32_t *blen = malloc(bn * sizeof(uint32_t));
	scan_result *br = malloc(bn * sizeof(*br));
	if (bp && bo && blen && br) {
		for (int i = 0; i < bn; i++) {
			memcpy(bp + (size_t)i * fl, pool + off[i % np], fl);
			bo[i] = (uint32_t)((size_t)i * fl);
			blen[i] = fl;
		}
		double best = 1e9;
		for (int r = 0; r < 5; r++) {
			struct timespec a, b;
			clock_gettime(CLOCK_MONOTONIC, &a);
			if (gpu_scan_batch(bp, (uint32_t)((size_t)bn * fl), bo, blen, bn, br) != 0)
				break;
			clock_gettime(CLOCK_MONOTONIC, &b);
			double s = (b.tv_sec - a.tv_sec) + (b.tv_nsec - a.tv_nsec) / 1e9;
			if (s < best) best = s;
		}
		printf("throughput: %d frames in %.3f ms = %.1f Mpps (incl. H2D+kernel+D2H)\n",
		       bn, best * 1e3, bn / best / 1e6);
	}
	free(bp); free(bo); free(blen); free(br);

	printf("%s\n", fails ? "GPU TEST FAILED" : "GPU TEST PASSED");
	return fails ? 1 : 0;
}
