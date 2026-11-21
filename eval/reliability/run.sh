#!/usr/bin/env bash
# Reliability harness for SimpleEvents. Writes eval/results/reliability.{json,md}.
#   eval/reliability/run.sh              full run (about 10 to 20 minutes)
#   QUICK=1 eval/reliability/run.sh      small counts, a few minutes at most
#   ONLY=determinism,replay ...          run a subset (determinism soak memory stream replay features robustness fuzz)
#   SE_BIN=/path/to/simple-events        use a prebuilt binary instead of building HEAD
# Sources are discovered from `generate --help`: whatever is registered is tested, with no change here.
set -euo pipefail
cd "$(dirname "$0")/../.."
if [ -z "${SE_BIN:-}" ]; then
  SE_BIN="$(mktemp -d)/simple-events"
  go build -o "$SE_BIN" ./cmd/simple-events
fi
export SE_BIN OUT_DIR="${OUT_DIR:-eval/results}" QUICK="${QUICK:-0}" ONLY="${ONLY:-}"
exec go run eval/reliability/harness.go
