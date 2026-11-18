#!/usr/bin/env bash
# Runs the accuracy evaluation and writes eval/results/accuracy.json and accuracy.md.
# Usage: eval/accuracy/run.sh      (from anywhere; needs only Go)
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root"
tags=""
# The GCP reference check needs the GCP libraries, which arrive in go.mod with the GCP source.
if grep -q 'cloud.google.com/go/logging' go.mod; then tags="-tags evalgcp"; fi
SIMPLE_EVENTS_EVAL=1 go test ./eval/accuracy -count=1 -run TestAccuracy -v $tags "$@"
