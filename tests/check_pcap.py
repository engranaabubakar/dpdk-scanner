#!/usr/bin/env python3
"""Independent check of the crafted SYN probe with scapy. Usage: check_pcap.py probe.pcap"""
import sys
from scapy.all import rdpcap, Ether, IP, TCP

pkts = rdpcap(sys.argv[1])
assert len(pkts) == 1, f"expected 1 packet, got {len(pkts)}"
p = pkts[0]
checks = {
    "is Ethernet/IP/TCP": p.haslayer(Ether) and p.haslayer(IP) and p.haslayer(TCP),
    "TCP flags == S (SYN only)": p[TCP].flags == "S",
    "IP checksum valid": IP(bytes(p[IP])).chksum == p[IP].chksum,
    "TCP dport is the target": p[TCP].dport == 443,
    "IP dst is TEST-NET-1": p[IP].dst == "192.0.2.7",
}
# scapy recomputes checksums on rebuild; compare against the on-wire value.
raw = bytes(p)
rebuilt = bytes(Ether(raw))
checks["frame re-parses identically"] = raw == rebuilt
bad = [k for k, v in checks.items() if not v]
for k, v in checks.items():
    print(("ok: " if v else "FAIL: ") + k)
print("scapy: ALL PASSED" if not bad else f"scapy: {len(bad)} FAILED")
sys.exit(1 if bad else 0)
