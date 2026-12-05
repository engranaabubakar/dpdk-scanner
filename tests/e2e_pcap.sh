#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# End-to-end test without a NIC: probe_gen and rcv_handle run on DPDK net_pcap
# virtual ports, tests/reply_sim.py plays the targets, a private redis-server
# receives the results, and tests/e2e_check.py compares everything with the
# generator's ground truth.  Needs a DPDK build that ships the pcap PMD
# (DPDK_PREFIX), scapy and redis-server.
#
#   DPDK_PREFIX=/path/to/dpdk/install tests/e2e_pcap.sh [--evasive] [--gpu]
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
: "${DPDK_PREFIX:?set DPDK_PREFIX to a DPDK install with librte_net_pcap}"
LIBDIR="$(dirname "$(find "$DPDK_PREFIX" -name libdpdk.pc | head -1)")/.."
PMDS="$(find "$LIBDIR" -maxdepth 2 -type d -name 'pmds-*' | head -1)"
OUT="${OUT:-$REPO/results/e2e-$(date -u +%Y%m%dT%H%M%SZ)}"
EVASIVE="" GPU="" MESON_GPU=false
for a in "$@"; do
	case "$a" in
	--evasive) EVASIVE=--evasive ;;
	--gpu) GPU=--gpu; MESON_GPU=true ;;
	*) echo "unknown option $a"; exit 2 ;;
	esac
done
mkdir -p "$OUT"
echo "[*] output: $OUT"

BUILD="$OUT/build"
PKG_CONFIG_PATH="$LIBDIR/pkgconfig" meson setup "$BUILD" "$REPO/src" -Dgpu=$MESON_GPU >"$OUT/meson.log"
ninja -C "$BUILD" >>"$OUT/meson.log"
export LD_LIBRARY_PATH="$LIBDIR:${LD_LIBRARY_PATH:-}"

SRC_IP=10.0.0.1
ADDR=192.0.2.0/28
PORTS=20-80
KEY=$(od -An -tx8 -N8 /dev/urandom | tr -d ' ')
EAL=(--no-huge --no-pci -m 512 -d "$PMDS" --log-level=user1.info)

python3 -c "from scapy.all import wrpcap; wrpcap('$OUT/empty.pcap', [])"

echo "[*] probe_gen: 3 TX workers $EVASIVE"
"$BUILD/probe_gen" -l 0-3 --file-prefix "e2e-tx-$$" "${EAL[@]}" \
	--vdev "net_pcap0,rx_pcap=$OUT/empty.pcap,tx_pcap=$OUT/probes0.pcap,tx_pcap=$OUT/probes1.pcap,tx_pcap=$OUT/probes2.pcap" \
	-- --scan-addresses $ADDR --scan-ports $PORTS --src-ip $SRC_IP --key "$KEY" \
	--dst-mac 02:00:00:00:00:aa --pps 200000 $EVASIVE >"$OUT/probe_gen.log" 2>&1
tail -1 "$OUT/probe_gen.log"

python3 "$REPO/tests/reply_sim.py" $SRC_IP "$OUT/replies" 2 \
	"$OUT"/probes0.pcap "$OUT"/probes1.pcap "$OUT"/probes2.pcap

REDIS_PORT=$((20000 + RANDOM % 20000))
redis-server --bind 127.0.0.1 --port $REDIS_PORT --save "" --appendonly no \
	--dir "$OUT" --logfile "$OUT/redis.log" &
REDIS_PID=$!
trap 'kill $REDIS_PID 2>/dev/null || true' EXIT
for _ in $(seq 50); do redis-cli -p $REDIS_PORT ping >/dev/null 2>&1 && break; sleep 0.1; done

echo "[*] rcv_handle: 2 RX workers, banners, Redis $GPU"
"$BUILD/rcv_handle" -l 4-6 --file-prefix "e2e-rx-$$" "${EAL[@]}" \
	--vdev "net_pcap1,rx_pcap=$OUT/replies.q0.pcap,rx_pcap=$OUT/replies.q1.pcap,tx_pcap=$OUT/sent0.pcap,tx_pcap=$OUT/sent1.pcap" \
	-- -q 2 --src-ip $SRC_IP --key "$KEY" --scan-addresses $ADDR --scan-ports $PORTS \
	--banners --redis 127.0.0.1:$REDIS_PORT --redis-prefix e2e $GPU \
	--duration 3 -s -o "$OUT/results.txt" >"$OUT/rcv_handle.log" 2>&1
grep 'pkts seen' "$OUT/rcv_handle.log"

redis-cli -p $REDIS_PORT smembers e2e:open >"$OUT/redis_open.txt"
redis-cli -p $REDIS_PORT hgetall e2e:service >"$OUT/redis_service.txt"

python3 "$REPO/tests/e2e_check.py" "$OUT" $ADDR $PORTS $SRC_IP ${EVASIVE:+evasive}
