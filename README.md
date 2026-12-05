# DPDK-based Network Scanner

High-speed TCP SYN port scanner.

> **Authorised use only.** Scan only networks you own or have permission to assess.

## Which NIC do I need?

The scanner is **not tied to Mellanox**. Pick the mode your machine supports:

| Your machine | Mode |
|---|---|
| A NIC with a DPDK driver (Intel, Mellanox/NVIDIA, Broadcom, ...) | **DPDK mode**: full scanner (`probe_gen` + `rcv_handle`) |
| No DPDK | **XDP mode**: full scanner on any Linux interface (`ebpf/xdp_scan`: AF_PACKET sender + eBPF/XDP receiver) |

Hardware features are used when the NIC has them and skipped when it does not:
checksum offload, `rte_flow` filtering, RSS and the GPU are all optional.

## Install

### 1. Packages (Ubuntu)

```bash
sudo apt install build-essential meson ninja-build pkg-config python3-pyelftools \
                 libnuma-dev clang llvm libbpf-dev
```

### 2a. DPDK mode

Install DPDK ≥ 21.11, either from your distribution (`sudo apt install dpdk dpdk-dev`)
or from https://core.dpdk.org/download/. For Mellanox/NVIDIA cards, the DPDK that
ships with MLNX_OFED/DOCA also works.

Reserve hugepages and give the NIC to DPDK:

```bash
echo 1024 | sudo tee /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages
sudo dpdk-devbind.py -b vfio-pci <PCI-address>   # Intel and most NICs
# Mellanox/NVIDIA NICs stay on their kernel driver (mlx5_core); no binding needed
```

Build:

```bash
cd src
meson setup build          # optional GPU support: meson setup build -Dgpu=true
ninja -C build
meson test -C build
```

### 2b. XDP mode (no DPDK)

Only `clang`, `llvm` and `libbpf-dev` are needed:

```bash
cd ebpf
make                       # -> ebpf_program.o + xdp_scan
```

## Run

### DPDK mode

Set the targets, ports, your source IP and gateway MAC in `config/probe.yaml`, then:

```bash
bash scripts/run_scan.sh
```

Open ports are written to `results/open_ports.txt`. Useful options:

| Option | Where | Effect |
|---|---|---|
| `--banners` | `RX_EXTRA` | identify services (ssh, ftp, smtp, http, ...) |
| `--redis host:port` | `RX_EXTRA` | also store results in Redis |
| `--gpu` | `RX_EXTRA` | classify replies on the GPU (needs `-Dgpu=true`) |
| `--evasive`, `--adaptive` | after the script | stealthier probes; rate follows spare bandwidth |

```bash
RX_EXTRA="--banners --redis 127.0.0.1:6379" bash scripts/run_scan.sh --adaptive
```

### XDP mode (no DPDK)

Set `nic.iface` in `config/probe.yaml` as well, then:

```bash
sudo ebpf/xdp_scan --config config/probe.yaml --threads 4
```

`xdp_scan` loads and attaches the XDP program (native mode, or generic if the
driver has no XDP support), sends the probes, collects replies for `--cooldown`
seconds (default 5), writes the open ports to the results file and Redis, then
detaches. Options: `--iface`, `--threads N`, `--pps N`, `--randomize`,
`--evasive`, `--xdp-mode auto|native|skb`, `--redis host:port`, `-o FILE`.
Service banners (`--banners`) and `--gpu` are available in DPDK mode only.

## Citation

If you use this scanner in your work, please cite:

```bibtex
@article{abubakar2023portscanning,
  author  = {Abu Bakar, Rana and Kijsirikul, Boonserm},
  title   = {Enhancing Network Visibility and Security with Advanced Port Scanning Techniques},
  journal = {Sensors},
  year    = {2023},
  volume  = {23},
  number  = {17},
  pages   = {7541},
  doi     = {10.3390/s23177541}
}
```

## License

`src/` and `tests/`: MIT. `ebpf/` is GPL-2.0 (required for the kernel XDP program).
