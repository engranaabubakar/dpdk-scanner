// SPDX-License-Identifier: MIT
//
// GPU-accelerated response-packet analysis for the scanner.
//
// One CUDA thread classifies one received frame: if it is a TCP segment with
// SYN+ACK set (an open-port probe reply) the thread records (source IP, source
// port).  This is the batch path that complements the per-packet DPDK/XDP
// receive loops for high response-packet rates.

#include "synack_scan.h"
#include "../src/classify.h"
#include <cuda_runtime.h>
#include <cstdio>
#include <cstring>

#define ETH_HLEN   14
#define ETHERTYPE_IPV4 0x0800
#define IPPROTO_TCP_   6
#define TCP_SYN 0x02
#define TCP_ACK 0x10

__device__ static inline uint16_t rd16(const uint8_t *p)
{
	return (uint16_t)((p[0] << 8) | p[1]);          // network order -> host
}
__device__ static inline uint32_t rd32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | p[3];
}

__global__ static void
synack_kernel(const uint8_t *pkts, const uint32_t *offsets,
	      const uint32_t *lens, int n, scan_result *out)
{
	int i = blockIdx.x * blockDim.x + threadIdx.x;
	if (i >= n)
		return;

	out[i].open = 0;
	const uint8_t *p = pkts + offsets[i];
	uint32_t len = lens[i];
	if (len < ETH_HLEN + 20 + 20)
		return;
	if (rd16(p + 12) != ETHERTYPE_IPV4)
		return;

	const uint8_t *ip = p + ETH_HLEN;
	uint32_t ihl = (ip[0] & 0x0f) * 4;
	if (ihl < 20 || ETH_HLEN + ihl + 20 > len)
		return;
	if (ip[9] != IPPROTO_TCP_)
		return;

	const uint8_t *tcp = ip + ihl;
	uint8_t flags = tcp[13];
	if ((flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK)) {
		out[i].open = 1;
		out[i].src_ip = rd32(ip + 12);   // source = the scanned open host
		out[i].src_port = rd16(tcp + 0); // source port = the open port
	}
}

#define CK(call) do { cudaError_t e_ = (call); if (e_ != cudaSuccess) { \
	fprintf(stderr, "CUDA error %s at %s:%d\n", cudaGetErrorString(e_), \
		__FILE__, __LINE__); return -1; } } while (0)

// Classify a batch of frames on the GPU.  pkts is the concatenation of all
// frames; offsets[i]/lens[i] delimit frame i.  results[] must hold n entries.
extern "C" int
gpu_scan_batch(const uint8_t *pkts, uint32_t total_bytes,
	       const uint32_t *offsets, const uint32_t *lens,
	       int n, scan_result *results)
{
	if (n <= 0)
		return 0;
	uint8_t *d_pkts = nullptr; uint32_t *d_off = nullptr, *d_len = nullptr;
	scan_result *d_out = nullptr;

	CK(cudaMalloc(&d_pkts, total_bytes));
	CK(cudaMalloc(&d_off, n * sizeof(uint32_t)));
	CK(cudaMalloc(&d_len, n * sizeof(uint32_t)));
	CK(cudaMalloc(&d_out, n * sizeof(scan_result)));

	CK(cudaMemcpy(d_pkts, pkts, total_bytes, cudaMemcpyHostToDevice));
	CK(cudaMemcpy(d_off, offsets, n * sizeof(uint32_t), cudaMemcpyHostToDevice));
	CK(cudaMemcpy(d_len, lens, n * sizeof(uint32_t), cudaMemcpyHostToDevice));

	int threads = 256, blocks = (n + threads - 1) / threads;
	synack_kernel<<<blocks, threads>>>(d_pkts, d_off, d_len, n, d_out);
	CK(cudaGetLastError());
	CK(cudaDeviceSynchronize());

	CK(cudaMemcpy(results, d_out, n * sizeof(scan_result), cudaMemcpyDeviceToHost));

	cudaFree(d_pkts); cudaFree(d_off); cudaFree(d_len); cudaFree(d_out);
	return 0;
}

// ---- in-pipeline classifier (rcv_handle --gpu) -----------------------------

__global__ static void
classify_kernel(const uint8_t *pkts, const uint32_t *lens, int n, uint64_t key,
		uint32_t scanner_ip, scan_verdict *out)
{
	int i = blockIdx.x * blockDim.x + threadIdx.x;
	if (i >= n)
		return;
	// Only the first GPU_SNAP bytes are staged; the parser reads headers
	// only (<= 14 + 60 + 20 bytes) and uses lens[i] for the payload bounds.
	scan_classify_frame(pkts + (size_t)i * GPU_SNAP, lens[i], key, scanner_ip,
			    &out[i]);
}

extern "C" int
gpu_ctx_init(struct gpu_ctx *g, int max_pkts, int device)
{
	cudaStream_t s;
	memset(g, 0, sizeof(*g));
	g->max_pkts = max_pkts;
	CK(cudaSetDevice(device));
	CK(cudaStreamCreateWithFlags(&s, cudaStreamNonBlocking));
	g->stream = s;
	CK(cudaMallocHost((void **)&g->h_pkts, (size_t)max_pkts * GPU_SNAP));
	CK(cudaMallocHost((void **)&g->h_len, max_pkts * sizeof(uint32_t)));
	CK(cudaMallocHost((void **)&g->h_out, max_pkts * sizeof(scan_verdict)));
	CK(cudaMalloc(&g->d_pkts, (size_t)max_pkts * GPU_SNAP));
	CK(cudaMalloc(&g->d_len, max_pkts * sizeof(uint32_t)));
	CK(cudaMalloc(&g->d_out, max_pkts * sizeof(scan_verdict)));
	return 0;
}

extern "C" int
gpu_classify(struct gpu_ctx *g, int n, uint64_t key, uint32_t scanner_ip)
{
	cudaStream_t s = (cudaStream_t)g->stream;
	if (n <= 0)
		return 0;
	if (n > g->max_pkts)
		return -1;
	CK(cudaMemcpyAsync(g->d_pkts, g->h_pkts, (size_t)n * GPU_SNAP,
			   cudaMemcpyHostToDevice, s));
	CK(cudaMemcpyAsync(g->d_len, g->h_len, n * sizeof(uint32_t),
			   cudaMemcpyHostToDevice, s));
	int threads = 256, blocks = (n + threads - 1) / threads;
	classify_kernel<<<blocks, threads, 0, s>>>((const uint8_t *)g->d_pkts,
		(const uint32_t *)g->d_len, n, key, scanner_ip,
		(scan_verdict *)g->d_out);
	CK(cudaGetLastError());
	CK(cudaMemcpyAsync(g->h_out, g->d_out, n * sizeof(scan_verdict),
			   cudaMemcpyDeviceToHost, s));
	CK(cudaStreamSynchronize(s));
	return 0;
}

extern "C" void
gpu_ctx_free(struct gpu_ctx *g)
{
	cudaFreeHost(g->h_pkts); cudaFreeHost(g->h_len); cudaFreeHost(g->h_out);
	cudaFree(g->d_pkts); cudaFree(g->d_len); cudaFree(g->d_out);
	if (g->stream)
		cudaStreamDestroy((cudaStream_t)g->stream);
	memset(g, 0, sizeof(*g));
}
