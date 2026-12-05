/* SPDX-License-Identifier: MIT
 * GPU batch response-packet analysis API. */
#ifndef SYNACK_SCAN_H
#define SYNACK_SCAN_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* One classification result per input frame. */
struct scan_result {
	uint32_t src_ip;   /* host order; open host when open == 1  */
	uint16_t src_port; /* host order; open port when open == 1  */
	uint8_t  open;     /* 1 if the frame is a TCP SYN-ACK reply */
};
typedef struct scan_result scan_result;

/* Classify n frames on the GPU.  `pkts` concatenates all frames (total_bytes);
 * offsets[i]/lens[i] delimit frame i.  results must hold n entries.
 * Returns 0 on success, -1 on a CUDA error. */
int gpu_scan_batch(const uint8_t *pkts, uint32_t total_bytes,
		   const uint32_t *offsets, const uint32_t *lens,
		   int n, scan_result *results);

/* ---- in-pipeline classifier used by rcv_handle --gpu ----
 * Persistent device buffers, pinned host staging and a CUDA stream per
 * receive worker.  Each GPU thread runs scan_classify_frame() (src/classify.h)
 * on one frame: IPv4/TCP parsing plus the keyed cookie check that separates
 * probe responses from normal traffic.  The worker copies the first
 * GPU_SNAP bytes of each frame into h_pkts at offset i * GPU_SNAP and sets
 * h_len[i] to the frame's real length; verdicts come back in h_out. */
#define GPU_SNAP 192u
struct scan_verdict;
struct gpu_ctx {
	int max_pkts;
	uint8_t *h_pkts;
	uint32_t *h_len;
	struct scan_verdict *h_out;
	void *d_pkts, *d_len, *d_out, *stream;
};

int gpu_ctx_init(struct gpu_ctx *g, int max_pkts, int device);
int gpu_classify(struct gpu_ctx *g, int n, uint64_t key, uint32_t scanner_ip);
void gpu_ctx_free(struct gpu_ctx *g);

#ifdef __cplusplus
}
#endif

#endif
