#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Accuracy and speed of the DPDK scanner, the XDP scanner and nmap -sS against
# the same targets with known ground truth.  Everything runs in two private
# network namespaces joined by a veth pair (host interfaces untouched):
#   target ns:  192.0.2.1-254, real TCP listeners on randomly chosen ports
#               (seeded), some ports filtered with iptables DROP
#   scanner ns: 10.0.0.1; DPDK runs on the veth through the af_packet PMD
# Ground truth = the listener list, never a scanner's output.
# Conditions: no loss, and LOSS% loss on the target's replies (tc netem).
#
#   sudo DPDK_BUILD=<meson build dir> tests/bench_vs_nmap.sh [RUNS] [LOSS]
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
RUNS="${1:-3}"
LOSS="${2:-1}"
PPS="${PPS:-50000}"
OUT="${OUT:-$REPO/results/bench-$(date -u +%Y%m%dT%H%M%SZ)}"
: "${DPDK_BUILD:?set DPDK_BUILD to the meson build dir with probe_gen/rcv_handle}"
NS_S="bscan-$$" NS_T="btgt-$$"
ADDR=192.0.2.1-192.0.2.254
PORTS=1-1024
mkdir -p "$OUT"
echo "[*] output: $OUT"
{ echo "host=$(hostname) date=$(date -u +%FT%TZ) commit=$(git -C "$REPO" rev-parse --short HEAD)";
  echo "nmap=$(nmap --version | head -1)"; echo "kernel=$(uname -r)";
  echo "runs=$RUNS loss=$LOSS% pps=$PPS space=$ADDR x $PORTS"; } >"$OUT/meta.txt"

cleanup() {
	set +e
	[ -n "${LPID:-}" ] && kill "$LPID" 2>/dev/null
	ip netns del "$NS_S" 2>/dev/null
	ip netns del "$NS_T" 2>/dev/null
}
trap cleanup EXIT

ip netns add "$NS_S"
ip netns add "$NS_T"
ip link add vs0 netns "$NS_S" type veth peer name vt0 netns "$NS_T"
ip -n "$NS_S" addr add 10.0.0.1/24 dev vs0
ip -n "$NS_S" link set vs0 up
ip -n "$NS_S" link set lo up
ip -n "$NS_S" route add 192.0.2.0/24 dev vs0
for h in $(seq 1 254); do ip -n "$NS_T" addr add 192.0.2.$h/32 dev vt0; done
ip -n "$NS_T" link set vt0 up
ip -n "$NS_T" link set lo up
ip -n "$NS_T" route add 10.0.0.0/24 dev vt0
DST_MAC=$(ip -n "$NS_T" -br link show vt0 | awk '{print $3}')

# Ground truth: 800 random (host, port) listeners; 150 of the other targets
# filtered (silently dropped).  Seeded so every run sees the same network.
ip netns exec "$NS_T" python3 - "$OUT" >"$OUT/listeners.log" 2>&1 <<'PY' &
import random, socket, subprocess, sys, time
out = sys.argv[1]
rng = random.Random(20261205)
space = [(f"192.0.2.{h}", p) for h in range(1, 255) for p in range(1, 1025)]
picked = rng.sample(space, 950)
opened, filtered = picked[:800], picked[800:]
socks = []
for ip, port in opened:
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((ip, port)); s.listen(4096); socks.append(s)
for ip, port in filtered:
    subprocess.run(["iptables", "-A", "INPUT", "-p", "tcp", "-d", ip,
                    "--dport", str(port), "-j", "DROP"], check=True)
open(f"{out}/truth_open.txt", "w").write("".join(f"{i}:{p}\n" for i, p in sorted(opened)))
open(f"{out}/truth_filtered.txt", "w").write("".join(f"{i}:{p}\n" for i, p in sorted(filtered)))
print("listening", len(socks), "filtered", len(filtered), flush=True)
time.sleep(86400)
PY
LPID=$!
for _ in $(seq 300); do grep -q listening "$OUT/listeners.log" 2>/dev/null && break; sleep 0.1; done
cat "$OUT/listeners.log"

in_s() { ip netns exec "$NS_S" "$@"; }

run_nmap() {   # $1 = result file
	in_s nmap -sS -n -Pn -T4 -p $PORTS --open -oG "$1.gnmap" 192.0.2.1-254 >"$1.log" 2>&1
	awk '/Ports:/ { ip=$2; n=split($0, a, "Ports: "); split(a[2], ps, ", ");
	     for (i in ps) { split(ps[i], f, "/"); if (f[2]=="open") print ip":"f[1] } }' \
		"$1.gnmap" | sort >"$1"
}

run_xdp() {
	in_s "$REPO/ebpf/xdp_scan" --iface vs0 --scan-addresses $ADDR --scan-ports $PORTS \
		--src-ip 10.0.0.1 --dst-mac "$DST_MAC" --pps "$PPS" --cooldown 3 \
		-o "$1.raw" 2>"$1.log"
	sed 's/^OPEN //' "$1.raw" | sort >"$1"
}

run_dpdk() {
	local key; key=$(od -An -tx8 -N8 /dev/urandom | tr -d ' ')
	local eal=(--no-huge --no-pci -m 1024 --log-level=user1.info)
	# rcv_handle stops by itself: 2 s start-up + send time + 3 s for late replies
	# (a SIGINT from this script would not reach it: background jobs ignore INT)
	local dur=$(( 254 * 1024 / PPS + 6 ))
	in_s "$DPDK_BUILD/rcv_handle" -l 0-1 --file-prefix "brx$$" "${eal[@]}" \
		--vdev "net_af_packet0,iface=vs0,qpairs=1" -- -q 1 --src-ip 10.0.0.1 \
		--key "$key" --scan-addresses $ADDR --scan-ports $PORTS -s \
		--duration "$dur" -o "$1.raw" >"$1.rx.log" 2>&1 &
	local rx=$!
	sleep 2
	in_s "$DPDK_BUILD/probe_gen" -l 2-3 --file-prefix "btx$$" "${eal[@]}" \
		--vdev "net_af_packet1,iface=vs0,qpairs=1" -- --scan-addresses $ADDR \
		--scan-ports $PORTS --src-ip 10.0.0.1 --key "$key" --dst-mac "$DST_MAC" \
		--pps "$PPS" >"$1.tx.log" 2>&1
	wait $rx || true
	sed 's/^OPEN //' "$1.raw" | sort >"$1"
}

for cond in loss0 "loss$LOSS"; do
	if [ "$cond" != loss0 ]; then
		ip netns exec "$NS_T" tc qdisc add dev vt0 root netem loss "$LOSS%"
	fi
	for r in $(seq 1 "$RUNS"); do
		for s in dpdk xdp nmap; do
			f="$OUT/$cond.$s.run$r.txt"
			t0=$(date +%s.%N)
			"run_$s" "$f"
			t1=$(date +%s.%N)
			echo "$cond,$s,$r,$(echo "$t1 - $t0" | bc)" >>"$OUT/times.csv"
			echo "[*] $cond $s run $r: $(wc -l <"$f") open, $(echo "$t1 - $t0" | bc | cut -c1-6) s"
		done
	done
done

python3 "$REPO/tests/bench_score.py" "$OUT"
