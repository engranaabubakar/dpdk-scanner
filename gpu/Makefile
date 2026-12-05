# SPDX-License-Identifier: MIT
# Build the GPU batch classifier and its test. Requires the CUDA toolkit (nvcc).
# ARCH defaults to sm_86 (NVIDIA Ampere, e.g. A2 / A100).
NVCC ?= nvcc
ARCH ?= sm_86
NVCCFLAGS := -O2 -arch=$(ARCH) -std=c++14

all: libsynack_scan.a test_gpu

libsynack_scan.a: synack_scan.cu synack_scan.h
	$(NVCC) $(NVCCFLAGS) -c synack_scan.cu -o synack_scan.o
	ar rcs $@ synack_scan.o

test_gpu: ../tests/test_gpu.c libsynack_scan.a
	$(NVCC) $(NVCCFLAGS) -x c ../tests/test_gpu.c -L. -lsynack_scan -o test_gpu

test: test_gpu
	./test_gpu

clean:
	rm -f *.o *.a test_gpu

.PHONY: all test clean
