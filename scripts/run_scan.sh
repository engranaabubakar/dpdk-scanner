#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Launch the DPDK-based scanner.  Starts the receive
# handler on its own lcores, then the probe generator on a separate core set.  Both read config/probe.yaml;
# a fresh per-scan cookie key is drawn here and given to both, so rcv_handle
# can recognise replies to this scan's probes.
#
# ONLY scan address space you are authorised to assess.
#
#   CONFIG=config/probe.yaml TX_LCORES=0-7 RX_LCORES=8-12 scripts/run_scan.sh
# Any extra arguments go to probe_gen (e.g. --evasive, --adaptive).
set -euo pipefail

BIN="${BIN:-src/build}"
CONFIG="${CONFIG:-config/probe.yaml}"
TX_LCORES="${TX_LCORES:-0-7}"     # main + 7 TX workers
RX_LCORES="${RX_LCORES:-8-9}"     # main + one worker per RX queue (nic.queues)
RX_EXTRA="${RX_EXTRA:-}"          # e.g. "--banners --gpu --redis 127.0.0.1:6379"
KEY="$(od -An -tx8 -N8 /dev/urandom | tr -d ' ')"
RESULTS="$(awk -F'"' '/^ *results:/ {print $2}' "$CONFIG")"
RESULTS="${RESULTS:-results/open_ports.txt}"

mkdir -p "$(dirname "$RESULTS")"

echo "[*] receive handler -> $RESULTS"
# shellcheck disable=SC2086
sudo "$BIN/rcv_handle" -l "$RX_LCORES" -n 4 --file-prefix scan-rx -- \
	--config "$CONFIG" --key "$KEY" -s $RX_EXTRA &
RCV=$!
sleep 2

echo "[*] probe generator ($CONFIG)"
sudo "$BIN/probe_gen" -l "$TX_LCORES" -n 4 --file-prefix scan-tx -- \
	--config "$CONFIG" --key "$KEY" --stats "$@"

# Late replies still arrive after the last probe.
sleep "${COOLDOWN:-5}"
sudo kill -INT "$RCV" 2>/dev/null || true
wait "$RCV" 2>/dev/null || true
echo "[*] done. results in $RESULTS"
