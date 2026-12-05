#!/usr/bin/env python3
"""Score tests/bench_vs_nmap.sh results against the listener ground truth.

Writes OUT/summary.csv (one row per run) and OUT/summary.md (mean, min, max
per condition and scanner).  Usage: bench_score.py OUT
"""
import csv
import glob
import os
import statistics
import sys

out = sys.argv[1]
truth = set(open(f"{out}/truth_open.txt").read().split())
filtered = set(open(f"{out}/truth_filtered.txt").read().split())
times = {}
for cond, s, r, t in csv.reader(open(f"{out}/times.csv")):
    times[(cond, s, r)] = float(t)

rows = []
for path in sorted(glob.glob(f"{out}/loss*.*.run*.txt")):
    cond, scanner, run = os.path.basename(path)[:-4].split(".")
    found = open(path).read().split()
    got = set(found)
    tp, fp, fn = len(got & truth), len(got - truth), len(truth - got)
    rows.append({
        "condition": cond, "scanner": scanner, "run": run[3:],
        "tp": tp, "fp": fp, "fn": fn,
        "fp_on_filtered": len(got & filtered),
        "duplicates": len(found) - len(got),
        "recall": tp / len(truth), "precision": tp / len(got) if got else 0.0,
        "seconds": times[(cond, scanner, run[3:])],
    })

with open(f"{out}/summary.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0]))
    w.writeheader()
    w.writerows(rows)

lines = [f"Ground truth: {len(truth)} open, {len(filtered)} filtered, "
         f"{254 * 1024} targets. Runs per cell: "
         f"{len({r['run'] for r in rows})}.", "",
         "| condition | scanner | recall mean (min-max) | precision | FP | duplicates | time s mean (min-max) |",
         "|---|---|---|---|---|---|---|"]
for cond in sorted({r["condition"] for r in rows}):
    for s in ("dpdk", "xdp", "nmap"):
        rs = [r for r in rows if r["condition"] == cond and r["scanner"] == s]
        if not rs:
            continue
        rec = [r["recall"] for r in rs]
        t = [r["seconds"] for r in rs]
        lines.append(
            f"| {cond} | {s} | {100*statistics.mean(rec):.2f}% "
            f"({100*min(rec):.2f}-{100*max(rec):.2f}) | "
            f"{100*statistics.mean(r['precision'] for r in rs):.2f}% | "
            f"{sum(r['fp'] for r in rs)} | {sum(r['duplicates'] for r in rs)} | "
            f"{statistics.mean(t):.1f} ({min(t):.1f}-{max(t):.1f}) |")
open(f"{out}/summary.md", "w").write("\n".join(lines) + "\n")
print("\n".join(lines))
