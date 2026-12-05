#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# End-to-end test of the no-DPDK scanner (ebpf/xdp_scan) on a veth pair between
# two private network namespaces; the host's own interfaces are not touched and
# everything is removed on exit.  The target namespace runs real TCP listeners
# (Linux stack), so open/closed replies come from a real kernel.  Ground truth =
# the listener list below.  Normal traffic: real TCP connections from the
# scanner namespace to the target while the scan runs.
#
#   sudo tests/xdp_netns.sh [extra xdp_scan options, e.g. --evasive --threads 4]
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${OUT:-$REPO/results/xdp-$(date -u +%Y%m%dT%H%M%SZ)}"
NS_S="xscan-$$" NS_T="xtgt-$$"
mkdir -p "$OUT"
echo "[*] output: $OUT"

cleanup() {
	set +e
	[ -n "${LPID:-}" ] && kill "$LPID" 2>/dev/null
	[ -n "${RPID:-}" ] && kill "$RPID" 2>/dev/null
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
ip -n "$NS_S" route add 192.0.2.0/28 dev vs0
for h in $(seq 1 14); do ip -n "$NS_T" addr add 192.0.2.$h/32 dev vt0; done
ip -n "$NS_T" link set vt0 up
ip -n "$NS_T" link set lo up
ip -n "$NS_T" route add 10.0.0.0/24 dev vt0
DST_MAC=$(ip -n "$NS_T" -br link show vt0 | awk '{print $3}')

# Listeners: port 22 on every host, 80 on even hosts, 25 on .3 and .7,
# 8080 on .5 (outside the scanned ports).  Written as ground truth.
ip netns exec "$NS_T" python3 - "$OUT/truth.txt" >"$OUT/listeners.log" 2>&1 <<'PY' &
import socket, sys, time
spec = [(f"192.0.2.{h}", 22) for h in range(1, 15)]
spec += [(f"192.0.2.{h}", 80) for h in range(2, 15, 2)]
spec += [("192.0.2.3", 25), ("192.0.2.7", 25), ("192.0.2.5", 8080)]
socks = []
for ip, port in spec:
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((ip, port)); s.listen(4096); socks.append(s)
with open(sys.argv[1], "w") as f:
    for ip, port in spec:
        if 20 <= port <= 90:
            f.write(f"OPEN {ip}:{port}\n")
print("listening", len(socks), flush=True)
time.sleep(3600)
PY
LPID=$!
for _ in $(seq 50); do grep -q listening "$OUT/listeners.log" 2>/dev/null && break; sleep 0.1; done

# private Redis inside the scanner namespace
ip netns exec "$NS_S" redis-server --bind 127.0.0.1 --port 6390 --save "" \
	--appendonly no --dir "$OUT" --logfile "$OUT/redis.log" &
RPID=$!
for _ in $(seq 50); do ip netns exec "$NS_S" redis-cli -p 6390 ping >/dev/null 2>&1 && break; sleep 0.1; done

# normal traffic during the scan: real connections whose SYN-ACKs are not ours
( for _ in $(seq 20); do
	for t in 192.0.2.2:80 192.0.2.5:8080 192.0.2.9:22; do
		ip netns exec "$NS_S" timeout 1 bash -c "exec 3<>/dev/tcp/${t%:*}/${t#*:}" 2>/dev/null || true
	done
	sleep 0.05
  done ) &
NPID=$!

ip netns exec "$NS_S" "$REPO/ebpf/xdp_scan" --iface vs0 \
	--scan-addresses 192.0.2.0/28 --scan-ports 20-90 --src-ip 10.0.0.1 \
	--dst-mac "$DST_MAC" --pps 20000 --cooldown 2 \
	--redis 127.0.0.1:6390 --redis-prefix xdp -o "$OUT/results.txt" "$@" \
	2>"$OUT/xdp_scan.log"
wait $NPID || true
cat "$OUT/xdp_scan.log"
ip netns exec "$NS_S" redis-cli -p 6390 smembers xdp:open | sed 's/^/OPEN /' | sort >"$OUT/redis_open.txt"
ip -n "$NS_S" -d link show vs0 | grep -q 'prog/xdp' && echo "FAIL: XDP still attached" || echo "ok: XDP detached"

sort "$OUT/results.txt" >"$OUT/results.sorted"
sort "$OUT/truth.txt" >"$OUT/truth.sorted"
fail=0
if diff -q "$OUT/truth.sorted" "$OUT/results.sorted" >/dev/null; then
	echo "ok: open ports == ground truth ($(wc -l <"$OUT/truth.sorted") of $((16 * 71)) targets)"
else
	echo "FAIL: open ports differ from ground truth"; diff "$OUT/truth.sorted" "$OUT/results.sorted" | head; fail=1
fi
[ "$(sort -u "$OUT/results.txt" | wc -l)" = "$(wc -l <"$OUT/results.txt")" ] \
	&& echo "ok: no duplicate results" || { echo "FAIL: duplicates"; fail=1; }
diff -q "$OUT/results.sorted" "$OUT/redis_open.txt" >/dev/null \
	&& echo "ok: Redis == results file" || { echo "FAIL: Redis differs"; fail=1; }
grep -qE 'probes sent' "$OUT/xdp_scan.log" && grep -E 'other SYN-ACKs ignored' "$OUT/xdp_scan.log" | grep -qvE ' 0 other' \
	&& echo "ok: normal-traffic SYN-ACKs seen and ignored" || { echo "FAIL: no normal traffic ignored"; fail=1; }
[ $fail = 0 ] && echo "XDP E2E: ALL PASSED" || echo "XDP E2E: FAILED"
exit $fail
