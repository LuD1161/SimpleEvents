#!/usr/bin/env bash
# Runs the accuracy evaluation and writes eval/results/accuracy.json and accuracy.md.
# Usage: eval/accuracy/run.sh      (from anywhere; needs only Go)
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root"
SIMPLE_EVENTS_EVAL=1 go test ./eval/accuracy -count=1 -run TestAccuracy -v "$@"
