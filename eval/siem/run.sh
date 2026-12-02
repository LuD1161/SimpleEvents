#!/usr/bin/env bash
# SIEM evaluation harness: runs public detection content over one pinned SimpleEvents night and scores the alerts
# against the generator's labels. Writes eval/results/siem.{json,md}. See eval/siem/README.md.
#
#   eval/siem/run.sh                         build the binary from this tree, run every engine, score
#   SIMPLE_EVENTS_BIN=/path/simple-events    use a prebuilt binary instead of building the tree
#   ENGINES="sigma"                          run only these engine folders (default: every eval/siem/*/engine.sh)
#   HEADLINE=sigma/fair                      the run listed first in the report (default: sigma/fair if present)
#   WORK=/some/dir                           keep intermediate files there (default: a fresh temporary directory)
#   OUT_DIR=eval/results                     where siem.json and siem.md go
#
# Engine interface: eval/siem/<engine>/engine.sh EVENTS TRUTH WORKDIR [MODE] writes WORKDIR/alerts.jsonl
# ({alert, rule, level, event_id} per line) and optionally WORKDIR/engine.json (versions, commands, timings).
# An optional eval/siem/<engine>/modes file lists modes, one per line; each is run and scored separately.
# Exit code 3 from an engine means "prerequisites not installed": the engine is reported as skipped.
# Nothing here uses the network; engines read local, pinned copies of their tools and rules.
set -euo pipefail
siem="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$siem/../.." && pwd)"
cd "$root"
export SIMPLE_EVENTS_EVAL=1
t_start="$(date +%s.%N)"

WORK="${WORK:-$(mktemp -d)}"
mkdir -p "$WORK"
WORK="$(cd "$WORK" && pwd)"
OUT_DIR="${OUT_DIR:-eval/results}"
mkdir -p "$OUT_DIR"
commands=()

if [ -n "${SIMPLE_EVENTS_BIN:-}" ]; then
  bin="$SIMPLE_EVENTS_BIN"
  bin_source="prebuilt (SIMPLE_EVENTS_BIN)"
else
  bin="$WORK/simple-events"
  go build -o "$bin" ./cmd/simple-events
  commands+=("go build -o \$WORK/simple-events ./cmd/simple-events")
  bin_source="built from this tree"
fi

# The pinned night. Changing any of these changes every number in the results.
gen_args=(generate --scenarios all -n 20000 --seed 1 --end 2026-11-01T00:00:00Z
  --sources aws=0.4,gcp=0.2,okta=0.2,github=0.1,workspace=0.1 --labels "$WORK/truth.jsonl")
"$bin" "${gen_args[@]}" > "$WORK/events.jsonl" 2> "$WORK/generate.log"
"$bin" scenarios > "$WORK/scenarios.txt"
gen_cmd="simple-events ${gen_args[*]} > \$WORK/events.jsonl"
gen_cmd="${gen_cmd//$WORK/\$WORK}"
commands+=("\$WORK/$gen_cmd" "\$WORK/simple-events scenarios > \$WORK/scenarios.txt")

engines=()
if [ -n "${ENGINES:-}" ]; then
  for e in $ENGINES; do engines+=("$e"); done
else
  for f in "$siem"/*/engine.sh; do [ -e "$f" ] && engines+=("$(basename "$(dirname "$f")")"); done
fi

runs=()
skipped=()
for e in "${engines[@]}"; do
  eng="$siem/$e/engine.sh"
  [ -x "$eng" ] || { echo "run.sh: no executable $eng" >&2; exit 1; }
  modes=("")
  if [ -f "$siem/$e/modes" ]; then
    mapfile -t modes < <(grep -v '^\s*\(#\|$\)' "$siem/$e/modes")
  fi
  for m in "${modes[@]}"; do
    name="$e${m:+/$m}"
    dir="$WORK/runs/$name"
    echo "run.sh: engine $name" >&2
    set +e
    "$eng" "$WORK/events.jsonl" "$WORK/truth.jsonl" "$dir" ${m:+"$m"}
    rc=$?
    set -e
    if [ "$rc" = 3 ]; then
      echo "run.sh: $name skipped (prerequisites not installed, see its README section)" >&2
      skipped+=("$name")
      continue
    elif [ "$rc" != 0 ]; then
      echo "run.sh: $name failed (exit $rc)" >&2
      exit "$rc"
    fi
    commands+=("eval/siem/$e/engine.sh \$WORK/events.jsonl \$WORK/truth.jsonl \$WORK/runs/$name${m:+ $m}")
    runs+=("--run" "$name=$dir")
    if [ -s "$dir/alerts_hunting.jsonl" ]; then mkdir -p "$dir-hunting"; cp "$dir/alerts_hunting.jsonl" "$dir-hunting/alerts.jsonl"; [ -f "$dir/engine.json" ] && cp "$dir/engine.json" "$dir-hunting/engine.json"; runs+=("--run" "$name-hunting=$dir-hunting"); fi
  done
done
if [ "${#runs[@]}" = 0 ]; then
  echo "run.sh: no engine produced alerts (skipped: ${skipped[*]:-none})" >&2
  exit 1
fi
headline="${HEADLINE:-}"
if [ -z "$headline" ]; then
  if [ -d "$WORK/runs/sigma/fair" ]; then headline=sigma/fair; else headline="${runs[1]%%=*}"; fi
fi

t_end="$(date +%s.%N)"
cpu="$( (grep -m1 'model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2- | sed 's/^ *//') || true)"
[ -n "$cpu" ] || cpu="$(sysctl -n machdep.cpu.brand_string 2>/dev/null || echo unknown)"
ncpu="$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo '?')"
mem_kb="$( (grep -m1 MemTotal /proc/meminfo 2>/dev/null | awk '{print $2}') || true)"
sha() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
commands+=("python3 -I eval/siem/score.py --truth \$WORK/truth.jsonl --scenarios \$WORK/scenarios.txt --events \$WORK/events.jsonl ${runs[*]//$WORK/\$WORK} --json $OUT_DIR/siem.json --md $OUT_DIR/siem.md")

printf '%s\n' "${commands[@]}" > "$WORK/commands.txt"
python3 -I - "$WORK/meta.json" <<PY
import json, sys
meta = {
  "generated_utc": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "repo_commit": "$(git describe --always --dirty --abbrev=12 2>/dev/null || echo unknown)",
  "simple_events_version": "$("$bin" --version 2>&1 | head -n1)",
  "simple_events_binary": "$bin_source",
  "simple_events_sha256": "$(sha "$bin")",
  "go_version": "$(go env GOVERSION 2>/dev/null || echo unknown)",
  "python_version": "$(python3 -I -c 'import platform; print(platform.python_version())')",
  "machine": "$(uname -srm)",
  "cpu": "$cpu, $ncpu logical CPUs" + (", ${mem_kb:-0} kB RAM" if "${mem_kb:-}" else ""),
  "seed": 1,
  "generate_command": "simple-events ${gen_args[*]//$WORK/\$WORK}",
  "generate_summary": open("$WORK/generate.log", encoding="utf-8").read().strip().splitlines(),
  "events_sha256": "$(sha "$WORK/events.jsonl")",
  "truth_sha256": "$(sha "$WORK/truth.jsonl")",
  "engines_skipped": "${skipped[*]:-}".split(),
  "commands": open("$WORK/commands.txt", encoding="utf-8").read().splitlines(),
  "harness_seconds": round($t_end - $t_start, 2),
}
json.dump(meta, open(sys.argv[1], "w"), indent=1)
PY

redact=(--redact "$WORK=\$WORK" --redact "$root=.")
case "$OUT_DIR" in /*) redact+=(--redact "$OUT_DIR=\$OUT_DIR") ;; esac
[ -n "${ZIRCOLITE:-}" ] && redact+=(--redact "$(cd "$(dirname "$ZIRCOLITE")" && pwd)=\$ZIRCOLITE_DIR")
[ -n "${SIGMA_DIR:-}" ] && redact+=(--redact "$(cd "$SIGMA_DIR" && pwd)=\$SIGMA_DIR")
[ -n "${SUZAKU_DIR:-}" ] && redact+=(--redact "$(cd "$SUZAKU_DIR" && pwd)=\$SUZAKU_DIR")
[ -n "${PYSIGMA_VENV:-}" ] && redact+=(--redact "$(cd "$PYSIGMA_VENV" && pwd)=\$PYSIGMA_VENV")
[ -n "${ELASTIC_PKG_DIR:-}" ] && redact+=(--redact "$(cd "$ELASTIC_PKG_DIR" && pwd)=\$ELASTIC_PKG_DIR")
[ -n "${ESCU_DIR:-}" ] && [ -d "$ESCU_DIR" ] && redact+=(--redact "$(cd "$ESCU_DIR" && pwd)=\$ESCU_DIR")
[ -n "${SPLUNK_ADDONS_DIR:-}" ] && [ -d "$SPLUNK_ADDONS_DIR" ] && redact+=(--redact "$(cd "$SPLUNK_ADDONS_DIR" && pwd)=\$SPLUNK_ADDONS_DIR")
[ -n "${SIMPLE_EVENTS_BIN:-}" ] && redact+=(--redact "$SIMPLE_EVENTS_BIN=\$SIMPLE_EVENTS_BIN")

python3 -I "$siem/score.py" --truth "$WORK/truth.jsonl" --scenarios "$WORK/scenarios.txt" \
  --events "$WORK/events.jsonl" "${runs[@]}" --headline "$headline" --meta "$WORK/meta.json" \
  --json "$OUT_DIR/siem.json" --md "$OUT_DIR/siem.md" "${redact[@]}"
echo "run.sh: wrote $OUT_DIR/siem.json and $OUT_DIR/siem.md (work files in $WORK)" >&2
