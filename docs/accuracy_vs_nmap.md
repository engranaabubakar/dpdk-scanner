# Accuracy vs nmap: DPDK scanner, XDP scanner, `nmap -sS`

## Result

All three scanners found exactly the 800 open ports in the ground truth, in every
run, with and without 1% loss: recall 100%, precision 100%, no false positives,
no duplicates. None reported a filtered port as open.

| condition | scanner | recall mean (min-max) | precision | FP | duplicates | time s mean (min-max) |
|---|---|---|---|---|---|---|
| no loss | DPDK (`probe_gen` + `rcv_handle`) | 100.00% (100.00-100.00) | 100.00% | 0 | 0 | 11.1 (11.1-11.2) |
| no loss | XDP (`xdp_scan`) | 100.00% (100.00-100.00) | 100.00% | 0 | 0 | 8.3 (8.3-8.3) |
| no loss | nmap -sS -T4 | 100.00% (100.00-100.00) | 100.00% | 0 | 0 | 14.1 (13.9-14.2) |
| 1% reply loss | DPDK | 100.00% (100.00-100.00) | 100.00% | 0 | 0 | 11.1 (11.1-11.2) |
| 1% reply loss | XDP | 100.00% (100.00-100.00) | 100.00% | 0 | 0 | 8.3 (8.3-8.3) |
| 1% reply loss | nmap -sS -T4 | 100.00% (100.00-100.00) | 100.00% | 0 | 0 | 19.7 (18.9-21.0) |

Per-run rows: [accuracy_vs_nmap.csv](accuracy_vs_nmap.csv).

## Setup

- **Network:** two private network namespaces joined by a veth pair, on one host.
  The scanner has 10.0.0.1. The target has 192.0.2.1-254.
- **Scan space:** 254 hosts × ports 1-1024 = 260,096 targets.
- **Ground truth:** written by the target setup script, never taken from a scanner's
  output. A fixed seed (20261205) picks 800 (host, port) pairs, which get real
  Linux TCP listeners. Another 150 pairs are filtered with `iptables DROP`. All
  other targets are closed.
- **Scanners:**
  - DPDK: `probe_gen` and `rcv_handle` on the veth through DPDK's `af_packet`
    PMD (`--no-huge`, 1 TX worker, 1 RX queue).
  - XDP: `xdp_scan`, 1 sender thread, with XDP attached in native mode.
  - nmap: `nmap -sS -n -Pn -T4 -p 1-1024 --open`.
- **Rate:** DPDK and XDP were capped at `--pps 50000`. nmap sets its own rate.
- **Loss condition:** `tc netem loss 1%` on the target's egress, so only replies
  are lost.
- **Repeats:** 3 runs per scanner and condition.
- **Run:** host dellone, kernel 6.8.0-147-generic, Nmap 7.94SVN, DPDK from
  MLNX (22.11), 2026-12-05 18:15 UTC. Binaries were built from `c70438c`; its
  `src/` and `ebpf/` match `main` after #5.
- **Raw output:** `results/bench-20261205T181505Z/` on dellone (gitignored).
- **Reproduce:** `sudo DPDK_BUILD=<meson build dir> tests/bench_vs_nmap.sh 3 1`.

## How to read the times

- **DPDK and XDP times are set mostly by the configuration, not by how fast the
  scanners can go.** Sending takes 5.2 s at 50,000 pps (XDP measured 49,790 pps).
  XDP then waits 3 s for late replies. DPDK also waits 2 s for `rcv_handle` to
  start, then runs a fixed `--duration`. A higher `--pps` makes both faster; that
  was not measured here.
- **nmap adapts its rate,** so loss slows it down: 14.1 s became 19.7 s.
- **Speed on a physical NIC was not measured.** The veth/af_packet path does not
  show DPDK's line-rate advantage.

## Limits of this test

- **The 1% loss did not cost any scanner an open port.** A target whose SYN-ACK
  is lost keeps the half-open connection and retransmits the SYN-ACK about 1 s
  later. That retransmission arrives within the DPDK and XDP collection window,
  and nmap retransmits on its own. Probe (SYN) loss was not tested: DPDK and XDP
  send each probe once, while nmap retries. Higher loss rates were not tested
  either.
- **One target operating system** (the Linux stack) and one host.
