# Installation

Tested on Ubuntu with Mellanox/NVIDIA ConnectX and BlueField NICs.

## 1. System packages

```bash
sudo apt update
sudo apt install build-essential meson ninja-build pkg-config \
                 clang llvm libbpf-dev libpcap-dev python3-pyelftools
```

## 2. DPDK

Install DPDK ≥ 21.11 so that `pkg-config --modversion libdpdk` works. Either the
distribution package, the NIC vendor's DPDK (e.g. Mellanox/NVIDIA DOCA DPDK), or an
upstream build:

```bash
wget https://fast.dpdk.org/rel/dpdk-22.11.6.tar.xz
tar xf dpdk-22.11.6.tar.xz && cd dpdk-stable-22.11.6
meson setup build && ninja -C build && sudo ninja -C build install && sudo ldconfig
```

For a Mellanox SmartNIC also install the MLNX_OFED / DOCA drivers (RDMA + mlx5 PMD).

## 3. Hugepages (DPDK requirement)

```bash
echo 1024 | sudo tee /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages
```

## 4. GPU toolkit (optional, for the batch classifier)

Install the CUDA toolkit so `nvcc` is on `PATH`. Any Ampere or newer
GPU works. Override with `ARCH=` if needed.

```bash
nvcc --version
```

## 5. Build

```bash
cd src && meson setup build && ninja -C build && meson test -C build
cd ../ebpf && make
cd ../gpu && make && make test   # if a CUDA GPU is present
```

See [README.md](README.md) for running the scanner.
