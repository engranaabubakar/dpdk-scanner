# SPDX-License-Identifier: GPL-2.0
# Build the XDP receive program. Requires clang, llvm and libbpf headers.
ARCH := $(shell uname -m)
ASM_INC := /usr/include/$(ARCH)-linux-gnu

CLANG ?= clang
CFLAGS := -O2 -g -Wall -target bpf -I$(ASM_INC)

all: ebpf_program.o xdp_scan

# Full scanner without DPDK: AF_PACKET sender + XDP receive (needs libbpf-dev).
xdp_scan: xdp_scan.c ../src/scan_common.h ../src/cookie.h ../src/redis_out.c ../src/redis_out.h
	$(CC) -O2 -Wall -Wextra xdp_scan.c ../src/redis_out.c -lbpf -lpthread -o $@

ebpf_program.o: packet_processing_ebpf.c
	$(CLANG) $(CFLAGS) -c $< -o $@

load: ebpf_program.o
	@test -n "$(IFACE)" || { echo "set IFACE=<interface>"; exit 1; }
	sudo ip link set dev $(IFACE) xdp obj ebpf_program.o sec xdp

unload:
	@test -n "$(IFACE)" || { echo "set IFACE=<interface>"; exit 1; }
	sudo ip link set dev $(IFACE) xdp off

# Program test with BPF_PROG_TEST_RUN (loads, never attaches). Needs root.
test_xdp: ../tests/test_xdp.c ../src/cookie.h
	$(CC) -O2 -Wall $< -lbpf -o $@

test: ebpf_program.o test_xdp
	sudo ./test_xdp ebpf_program.o

clean:
	rm -f ebpf_program.o test_xdp xdp_scan

.PHONY: all load unload test clean
