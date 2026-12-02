#!/usr/bin/env bash
# Throughput evaluation of the generator. Thin wrapper: the harness is eval/throughput/main.go
# (behind the `eval` build tag). Writes eval/results/throughput.{json,md,csv}.
# Knobs (environment): MATRIX=smoke|standard|full, RUNS, WARMUP, OVERHEAD_RUNS, PROBE_SECONDS, SKIP, SE_GO_SRC, SE_GO_BIN.
# Heavy: the standard matrix takes about 40 minutes. MATRIX=smoke is a one-minute check.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
exec go run -tags eval ./eval/throughput "$@"
