#!/usr/bin/env python3
"""Checks for tests/e2e_pcap.sh.  Ground truth = reply_sim's truth.json.

Usage: e2e_check.py OUTDIR CIDR PORTLO-PORTHI SCANNER_IP [evasive]
"""
import ipaddress
import json
import sys
from collections import Counter

from scapy.all import IP, TCP, Raw, rdpcap

out, cidr, ports, scanner = sys.argv[1:5]
evasive = len(sys.argv) > 5
plo, phi = map(int, ports.split("-"))
net = ipaddress.ip_network(cidr)
space = {(str(h), p) for h in net for p in range(plo, phi + 1)}
truth = json.load(open(f"{out}/replies.truth.json"))
checks = {}

# --- probe generator ---
probes = [p for i in range(3) for p in rdpcap(f"{out}/probes{i}.pcap")]
per_q = [len(rdpcap(f"{out}/probes{i}.pcap")) for i in range(3)]
tgt = Counter((p[IP].dst, p[TCP].dport) for p in probes)
checks["every target probed exactly once (no dup, no omission)"] = (
    set(tgt) == space and max(tgt.values()) == 1)
checks["all 3 TX workers/queues used"] = all(n > 0 for n in per_q)
checks["probes are SYN from the scanner address"] = all(
    p[TCP].flags == "S" and p[IP].src == scanner for p in probes)
checks["random source ports (>90% distinct)"] = len({p[TCP].sport for p in probes}) > 0.9 * len(probes)
if evasive:
    opts = [dict((o[0], o[1]) for o in p[TCP].options if isinstance(o, tuple)) for p in probes]
    checks["evasive: MSS/SACK/TS/WScale options on every SYN"] = all(
        {"MSS", "SAckOK", "Timestamp", "WScale"} <= set(o) for o in opts)
    checks["evasive: TTL 64/128 mix"] = {p[IP].ttl for p in probes} == {64, 128}
    first = [(p[IP].dst, p[TCP].dport) for p in rdpcap(f"{out}/probes0.pcap")[:50]]
    checks["evasive: non-sequential order"] = first != sorted(first)

# --- receive handler ---
lines = open(f"{out}/results.txt").read().splitlines()
opened = [l.split()[1] for l in lines if l.startswith("OPEN ")]
services = {l.split()[1]: l.split()[2] for l in lines if l.startswith("SERVICE ")}
checks["OPEN set == ground truth"] = set(opened) == set(truth["open"])
checks["no duplicate OPEN lines (retransmitted SYN-ACKs)"] = len(opened) == len(set(opened))
checks["no false positives from normal traffic"] = not (set(opened) - set(truth["open"]))
checks["service per banner == ground truth"] = services == truth["service"]

sent = [p for i in range(2) for p in rdpcap(f"{out}/sent{i}.pcap")]
gets = {(p[IP].dst, p[TCP].dport) for p in sent
        if Raw in p and bytes(p[Raw]).startswith(b"GET / HTTP/1.0")}
http_open = {tuple(t.split(":")) for t in truth["open"] if t.endswith(":80")}
checks["HTTP request sent to every open :80"] = {(a, int(b)) for a, b in http_open} == gets
rst = {(p[IP].dst, p[TCP].dport) for p in sent if p[TCP].flags & 0x04}
checks["probe connections reset after the banner"] = set(
    tuple((a, int(b))) for a, b in (t.split(":") for t in truth["service"])) <= rst

# --- Redis ---
r_open = set(open(f"{out}/redis_open.txt").read().split())
r_svc = open(f"{out}/redis_service.txt").read().split()
checks["Redis open set == file"] = r_open == set(opened)
checks["Redis service hash == file"] = dict(zip(r_svc[::2], r_svc[1::2])) == services

bad = [k for k, v in checks.items() if not v]
for k, v in checks.items():
    print(("ok: " if v else "FAIL: ") + k)
print(f"targets={len(space)} probes={len(probes)} per_queue={per_q} "
      f"open_truth={len(truth['open'])} open_found={len(set(opened))} "
      f"banners_truth={len(truth['service'])} banners_found={len(services)}")
print("E2E: ALL PASSED" if not bad else f"E2E: {len(bad)} FAILED")
sys.exit(1 if bad else 0)
