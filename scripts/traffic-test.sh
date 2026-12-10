#!/bin/bash
# Traffic test environment: the real engine behind an emulated cellular link.
# See engine/loadtest_test.go for every knob. Examples:
#   scripts/traffic-test.sh
#   LP_DOWN_MBPS=10 LP_BUFFER_MS=1000 LP_BULK=8 scripts/traffic-test.sh
#   scripts/traffic-test.sh --matrix      # a few link profiles in one go
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export GOPATH="$ROOT/.tools/gopath" GOMODCACHE="$ROOT/.tools/mod" GOCACHE="$ROOT/.tools/cache"
GO="${GO:-$ROOT/.tools/go/bin/go}"
if [[ ! -x "$GO" ]]; then echo 'Go not found. Run scripts/bootstrap.sh or set GO to your Go executable.' >&2; exit 1; fi
OUT_DIR="${LP_OUT_DIR:-$ROOT/.build/traffic}"
mkdir -p "$OUT_DIR"
cd "$ROOT/engine"

run() {
  local label="$1"
  echo "=== $label"
  LP_LOADTEST=1 LP_LOADTEST_OUT="$OUT_DIR/$label.json" \
    "$GO" test -count=1 -run '^TestTrafficLoad$' -v -timeout 10m . | sed -n '/link:/,/^--- /p' | sed '$d'
  echo "    → $OUT_DIR/$label.json"
}

if [[ "${1:-}" == "--matrix" ]]; then
  LP_DOWN_MBPS=50 LP_BUFFER_MS=200  run good-5g
  LP_DOWN_MBPS=20 LP_BUFFER_MS=500  run lte
  LP_DOWN_MBPS=8  LP_BUFFER_MS=1500 LP_RTT_MS=80 run congested-lte
else
  run "${LP_LABEL:-run-$(date +%Y%m%d-%H%M%S)}"
fi
