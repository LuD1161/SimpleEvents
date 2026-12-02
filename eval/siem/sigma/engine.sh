#!/usr/bin/env bash
# Sigma engine for the SIEM harness: public SigmaHQ and Suzaku rules run statelessly (plus Suzaku correlations) in
# Zircolite over the vendor-native events. Called by eval/siem/run.sh, once per mode listed in ./modes.
#
#   engine.sh EVENTS TRUTH WORKDIR [MODE]      MODE: fair (default), fair-alias or default
#
# Writes WORKDIR/alerts.jsonl ({alert, rule, rule_id, level, event_id} per line) and WORKDIR/engine.json (versions,
# exact commands, timings). TRUTH is accepted for the common engine interface and is not read: detection sees only
# EVENTS.
#
# Needs, from the environment (no network access; see README.md or fetch.sh to obtain them):
#   ZIRCOLITE   path to the Zircolite binary of the pinned release (its config/ directory must sit next to it)
#   SIGMA_DIR   SigmaHQ sigma checkout at the pinned commit
#   SUZAKU_DIR  Yamato-Security suzaku-rules checkout at the pinned commit
#   SIEM_ALLOW_UNPINNED=1   run with other versions anyway (recorded as unpinned in the results)
#
# Modes:
#   default  Zircolite as shipped: no config (leaf-name flattening), Suzaku correlations as published (they fail to
#            load), no Suzaku skip lists, no Workspace parser. The "point the tool at the folder" baseline.
#   fair     full-JSON-path field mapping (mkcfg.py), Suzaku correlations loaded (patch_rules.py) with the event time
#            field set, Suzaku's do-not-load lists applied, and the Workspace Reports API parser (wsparse.py) feeding
#            Suzaku's Workspace rules. This is the headline. Rules see only the field names the raw logs carry.
#   fair-alias  fair, plus one Zircolite field alias: protoPayload.methodName is also readable as
#            gcp.audit.method_name. SigmaHQ's GCP rules test gcp.audit.method_name, the field name Elastic's GCP
#            integration gives after ingestion; no raw GCP audit log carries it, so in fair those rules cannot match.
#            This mode shows what they catch once a pipeline supplies that name.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
siem="$(dirname "$here")"
. "$here/pins.env"

events="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
truth="${2:?usage: engine.sh EVENTS TRUTH WORKDIR [MODE]}"
work="${3:?usage: engine.sh EVENTS TRUTH WORKDIR [MODE]}"
mode="${4:-fair}"
case "$mode" in fair|fair-alias|default) ;; *) echo "sigma/engine.sh: unknown mode '$mode' (fair, fair-alias, default)" >&2; exit 2 ;; esac
if [ "${SIMPLE_EVENTS_EVAL:-}" != 1 ]; then
  echo "sigma/engine.sh: evaluation harness; run eval/siem/run.sh (or set SIMPLE_EVENTS_EVAL=1)" >&2
  exit 2
fi

missing=0
for v in ZIRCOLITE SIGMA_DIR SUZAKU_DIR; do
  if [ -z "${!v:-}" ]; then echo "sigma/engine.sh: $v is not set" >&2; missing=1; fi
done
if [ "$missing" = 1 ]; then
  cat >&2 <<EOF
The Sigma engine reads local copies of its inputs and makes no network requests. Either set
  ZIRCOLITE=/path/to/Zircolite-$ZIRCOLITE_VERSION/Zircolite
  SIGMA_DIR=/path/to/sigma          (git checkout at $SIGMA_COMMIT)
  SUZAKU_DIR=/path/to/suzaku-rules  (git checkout at $SUZAKU_COMMIT)
or download the pinned versions once with: eval/siem/sigma/fetch.sh <dir>
EOF
  exit 3
fi

zdir="$(cd "$(dirname "$ZIRCOLITE")" && pwd)"
ZIRCOLITE="$zdir/$(basename "$ZIRCOLITE")"
zcfg="${ZIRCOLITE_CONFIG:-$zdir/config/config.yaml}"
rm -rf "$work"
mkdir -p "$work"
work="$(cd "$work" && pwd)"
# Every Zircolite call, the version probe included, runs inside the work dir: Zircolite writes its default
# zircolite.log and scratch files to the working directory, and they must not land in the caller's tree.
zver="$(cd "$work" && "$ZIRCOLITE" --version 2>&1 | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' | head -n1 | tr -d v)"
if command -v sha256sum >/dev/null; then zsha="$(sha256sum "$ZIRCOLITE" | cut -d' ' -f1)"
else zsha="$(shasum -a 256 "$ZIRCOLITE" | cut -d' ' -f1)"; fi
commit_of() { git -C "$1" rev-parse HEAD 2>/dev/null || echo unknown; }
dirty_of() { git -C "$1" status --porcelain 2>/dev/null | wc -l | tr -d ' '; }
sigma_commit="$(commit_of "$SIGMA_DIR")"
suzaku_commit="$(commit_of "$SUZAKU_DIR")"
pinned=true
[ "$zver" = "$ZIRCOLITE_VERSION" ] || pinned=false
[ "$sigma_commit" = "$SIGMA_COMMIT" ] || pinned=false
[ "$suzaku_commit" = "$SUZAKU_COMMIT" ] || pinned=false
[ "$(dirty_of "$SIGMA_DIR")" = 0 ] && [ "$(dirty_of "$SUZAKU_DIR")" = 0 ] || pinned=false
if [ "$pinned" != true ] && [ "${SIEM_ALLOW_UNPINNED:-0}" != 1 ]; then
  cat >&2 <<EOF
sigma/engine.sh: inputs differ from the pins in sigma/pins.env:
  Zircolite $zver (pinned $ZIRCOLITE_VERSION)
  sigma     $sigma_commit (pinned $SIGMA_COMMIT), local changes: $(dirty_of "$SIGMA_DIR")
  suzaku    $suzaku_commit (pinned $SUZAKU_COMMIT), local changes: $(dirty_of "$SUZAKU_DIR")
Set SIEM_ALLOW_UNPINNED=1 to run anyway; the results will say so.
EOF
  exit 4
fi

cd "$work"   # Zircolite writes scratch files to the working directory
: > alerts.jsonl
: > steps.tsv

step() { # name, then the command; records the exact command line and its wall time
  local name="$1"; shift
  local t0 t1
  t0="$(date +%s.%N)"
  "$@"
  t1="$(date +%s.%N)"
  printf '%s\t%s\t%s\n' "$name" "$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.3f", b-a}')" "$*" >> steps.tsv
}
zrun() { # name, then Zircolite arguments; Zircolite's own log goes to <name>.zlog, its console to <name>.log
  local name="$1"; shift
  step "zircolite:$name" "$ZIRCOLITE" "$@" -o "$name.json" -q -l "$name.zlog" > "$name.log" 2>&1 || {
    echo "sigma/engine.sh: Zircolite run '$name' failed, see $work/$name.log" >&2; tail -n 20 "$name.log" >&2; exit 5; }
}

step eventids python3 -I "$siem/eventids.py" "$events" > ids.txt

rules=(
  "$SIGMA_DIR/rules/cloud/aws"
  "$SIGMA_DIR/rules/cloud/gcp"
  "$SIGMA_DIR/rules/identity/okta"
  "$SIGMA_DIR/rules/application/github/audit"
  "$SUZAKU_DIR/sigma/aws/cloudtrail"
)

if [ "$mode" = default ]; then
  zrun main -e "$events" -j -r "${rules[@]}" "$SUZAKU_DIR/suzaku/aws/cloudtrail"
  step alerts:main python3 -I "$here/to_alerts.py" main.json ids.txt alerts.jsonl --prefix main
else
  step patch:aws python3 -I "$here/patch_rules.py" "$SUZAKU_DIR/suzaku/aws/cloudtrail" rules/suzaku_aws
  aliases=()
  [ "$mode" = fair-alias ] && aliases=(--alias protoPayload.methodName=gcp.audit.method_name)
  step config:main python3 -I "$here/mkcfg.py" ${aliases[@]+"${aliases[@]}"} "$zcfg" "$zdir/config/transforms/" cfg_main.yaml "$events"
  zrun main -e "$events" -j -r "${rules[@]}" rules/suzaku_aws -c cfg_main.yaml --timefield eventTime
  step alerts:main python3 -I "$here/to_alerts.py" main.json ids.txt alerts.jsonl --prefix main \
    --skip "$SUZAKU_DIR/config/aws_ignore_rule_list.txt" --skip "$SUZAKU_DIR/config/filtered_sigma_rules.txt"

  step parse:workspace python3 -I "$here/wsparse.py" "$events" workspace.jsonl workspace.idx
  if [ -s workspace.jsonl ]; then
    step patch:gws python3 -I "$here/patch_rules.py" "$SUZAKU_DIR/suzaku/gws" rules/suzaku_gws
    step config:workspace python3 -I "$here/mkcfg.py" "$zcfg" "$zdir/config/transforms/" cfg_workspace.yaml workspace.jsonl
    zrun workspace -e workspace.jsonl -j -r rules/suzaku_gws -c cfg_workspace.yaml --timefield id.time
    step alerts:workspace python3 -I "$here/to_alerts.py" workspace.json ids.txt alerts.jsonl --prefix ws \
      --rowmap workspace.idx --skip "$SUZAKU_DIR/config/gws_ignore_rule_list.txt"
  fi
fi

python3 -I - "$mode" "$zver" "$zsha" "$sigma_commit" "$suzaku_commit" "$pinned" "$events" <<'PY' > engine.json
import json, re, sys, glob
mode, zver, zsha, sigma, suzaku, pinned, events = sys.argv[1:]
steps = []
for line in open("steps.tsv", encoding="utf-8"):
    name, secs, cmd = line.rstrip("\n").split("\t", 2)
    steps.append({"step": name, "seconds": float(secs), "command": cmd})
runs = {}
for zlog in sorted(glob.glob("*.zlog")):
    text = open(zlog, encoding="utf-8", errors="replace").read()
    clean = lambda s: re.sub(r"\[/?[a-z ]*\]|\[link=[^\]]*\]|\[/link\]", "", s)
    loaded = re.search(r"\[\+\] (\d+) rules loaded", text)
    runs[zlog[:-5]] = {
        "rules_loaded": int(loaded.group(1)) if loaded else None,
        "errors": [clean(l.split("ERROR", 1)[1]).strip() for l in text.splitlines() if " ERROR " in l],
        "warnings": [clean(l.split("WARNING", 1)[1]).strip() for l in text.splitlines() if " WARNING " in l],
    }
json.dump({
    "engine": "sigma", "mode": mode, "events": events,
    "versions": {"zircolite": zver, "zircolite_sha256": zsha, "sigma_commit": sigma, "suzaku_commit": suzaku,
                 "pinned": pinned == "true"},
    "steps": steps, "zircolite_runs": runs,
}, sys.stdout, indent=1)
PY
echo "sigma/$mode: $(wc -l < alerts.jsonl | tr -d ' ') alert-event lines in $work/alerts.jsonl" >&2
