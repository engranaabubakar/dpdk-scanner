#!/usr/bin/env python3
"""Simulated targets for the end-to-end pcap test (tests/e2e_pcap.sh).

Reads the SYN probes probe_gen wrote, and writes the frames the targets would
send back, plus traffic that must NOT be reported:
  - open targets:    SYN-ACK (ack = ISN + 1), some retransmitted twice, then a
                     banner segment (server-first) or an HTTP reply
  - closed targets:  RST-ACK
  - normal traffic:  SYN-ACKs to the scanner with foreign acks, SYN-ACKs to
                     another address, UDP
The ground truth (which targets are open, and their service) is written as
JSON; it comes from this generator, never from the scanner's output.

Usage: reply_sim.py SCANNER_IP OUT_PREFIX NQUEUES probes.pcap [probes2.pcap ...]
"""
import json
import random
import sys

from scapy.all import IP, TCP, UDP, Ether, Raw, rdpcap, wrpcap

HTTP_PROBE_LEN = 18
BANNERS = {
    22: ("ssh", b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n"),
    21: ("ftp", b"220 ProFTPD Server (Debian) ready.\r\n"),
    25: ("smtp", b"220 mx.example.test ESMTP Postfix\r\n"),
    80: ("http", b"HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n"),
}

scanner_ip, prefix, nq = sys.argv[1], sys.argv[2], int(sys.argv[3])
probes = [p for f in sys.argv[4:] for p in rdpcap(f)]
rng = random.Random(7)

syns = [p for p in probes if TCP in p and p[TCP].flags == "S"]
targets = sorted({(p[IP].dst, p[TCP].dport) for p in syns})
truth_open = {t for t in targets if rng.random() < 0.3}
truth = {"probes": len(syns), "distinct_targets": len(targets),
         "open": sorted(f"{ip}:{port}" for ip, port in truth_open),
         "service": {}}

phase1, phase2 = [], []
for p in syns:
    ip, port = p[IP].dst, p[TCP].dport
    eth = Ether(src="02:00:00:00:00:aa", dst=p[Ether].src)
    if (ip, port) in truth_open:
        s = rng.getrandbits(32)
        sa = eth / IP(src=ip, dst=scanner_ip) / TCP(
            sport=port, dport=p[TCP].sport, flags="SA", seq=s, ack=p[TCP].seq + 1)
        phase1 += [sa] * (3 if rng.random() < 0.2 else 1)
        if port in BANNERS:
            svc, data = BANNERS[port]
            ack = p[TCP].seq + 1 + (HTTP_PROBE_LEN if port == 80 else 0)
            phase2.append(eth / IP(src=ip, dst=scanner_ip) / TCP(
                sport=port, dport=p[TCP].sport, flags="PA", seq=s + 1, ack=ack) / Raw(data))
            truth["service"][f"{ip}:{port}"] = svc
    else:
        phase1.append(eth / IP(src=ip, dst=scanner_ip) / TCP(
            sport=port, dport=p[TCP].sport, flags="RA", seq=0, ack=p[TCP].seq + 1))

# Normal traffic that is not a probe response.
noise = []
for i in range(200):
    ip, port = targets[rng.randrange(len(targets))]
    eth = Ether(src="02:00:00:00:00:bb", dst="02:00:00:00:00:01")
    noise.append(eth / IP(src=ip, dst=scanner_ip) / TCP(
        sport=port, dport=rng.randrange(1024, 65535), flags="SA",
        seq=rng.getrandbits(32), ack=rng.getrandbits(32)))
    noise.append(eth / IP(src=ip, dst="10.99.0.1") / TCP(
        sport=port, dport=40000, flags="SA", seq=1, ack=2))
    noise.append(eth / IP(src=ip, dst=scanner_ip) / UDP(sport=53, dport=5353) / Raw(b"x" * 20))
truth["noise_frames"] = len(noise)

frames = phase1 + noise
rng.shuffle(frames)
frames += phase2
for q in range(nq):
    wrpcap(f"{prefix}.q{q}.pcap", frames[q::nq])
with open(f"{prefix}.truth.json", "w") as f:
    json.dump(truth, f, indent=1)
print(f"reply_sim: {len(syns)} probes, {len(targets)} distinct targets, "
      f"{len(truth_open)} open, {len(truth['service'])} banners, {len(noise)} noise frames")
