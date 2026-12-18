#!/bin/bash
# Host-side git broker checks only (fast; no bubblewrap needed). Always run it under a
# time limit, e.g.
#   timeout 300 bash prototypes/sandbox/run-broker-tests.sh
# Everything lives under prototypes/sandbox/work-broker/ (wiped at start, removed at the end
# unless OBL_PROTO_KEEP_WORK=1). The in-sandbox broker cases are in run-tests.sh (run 3).
set -u
P=$(cd "$(dirname "$0")" && pwd)
W=${OBL_PROTO_BROKER_WORK:-$P/work-broker}
rm -rf "$W"; mkdir -p "$W"
cleanup() { [ "${OBL_PROTO_KEEP_WORK:-0}" = 1 ] || rm -rf "$W"; }
trap cleanup EXIT
python3 "$P/broker-unit.py" "$W" | tee "$W/results.txt" | grep -E '^(PASS|FAIL)'
echo "TOTAL: $(grep -c '^PASS' "$W/results.txt") pass, $(grep -c '^FAIL' "$W/results.txt") fail"
