#!/usr/bin/env bash
# Elastic engine for the SIEM harness. Called by eval/siem/run.sh (or by run-elastic.sh, which also starts and stops
# a local Elasticsearch and Kibana).
#
#   engine.sh EVENTS TRUTH WORKDIR [MODE]
#
# MODE (default: $ELASTIC_MODE, else kibana):
#   kibana     the headline. Fleet installs the pinned integrations; the Detection Engine API installs the pinned
#              prebuilt rules; every prebuilt rule for the five sources except machine_learning is enabled unchanged;
#              the records go through the integration pipelines (after 15 days of baseline history); Kibana's own
#              detection engine runs every rule over the night with a manual run (backfill), on the rule's own
#              interval and lookback; the alerts are read from .alerts-security.alerts-default.
#   emulated   fallback, not the vendor's detection engine: our own installer for the pipelines and templates and
#              our own KQL translator (rules.py) running query and eql rules once over the whole night, with no
#              scheduler, lookback, max_signals or suppression. Kept for a cluster without Kibana.
#
# Writes WORKDIR/alerts.jsonl ({alert, rule, rule_id, level, event_id} per line) and WORKDIR/engine.json, plus
# per-step details (setup.json, ingest*.json, detect.json or rules.json). TRUTH is accepted for the common engine
# interface and is not read.
#
# Environment (see README.md):
#   ES_URL, KIBANA_URL     Elasticsearch and Kibana at the pinned version (stack.sh starts both); KIBANA_URL is not
#                          needed in emulated mode
#   ES_USER, ES_PASSWORD   credentials (ES_USER defaults to elastic); never printed or written to any output
#   ES_INSECURE=1          skip TLS certificate verification
#   ELASTIC_PKG_DIR        directory holding the pinned package archives named in pins.env
#   ELASTIC_HISTORY        baseline history file to ingest before the night (kibana mode). Default: generated here
#                          with the same simple-events binary (SIMPLE_EVENTS_BIN, else the one run.sh built next to
#                          EVENTS): 15 days ending where the night starts, no planted scenarios, seed 2, the night's
#                          source mix and daily volume. ELASTIC_HISTORY=none ingests no history.
#   NIGHT_START, NIGHT_END the manual run range; default: the night's first and last record, to the whole hour
#   SIEM_ALLOW_UNPINNED=1  run with other versions anyway (recorded as unpinned in the results)
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
siem="$(dirname "$here")"
. "$here/pins.env"

events="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
truth="${2:?usage: engine.sh EVENTS TRUTH WORKDIR [MODE]}"
work="${3:?usage: engine.sh EVENTS TRUTH WORKDIR [MODE]}"
mode="${4:-${ELASTIC_MODE:-kibana}}"
case "$mode" in kibana|emulated) ;; *) echo "elastic/engine.sh: unknown mode $mode" >&2; exit 2 ;; esac
if [ "${SIMPLE_EVENTS_EVAL:-}" != 1 ]; then
  echo "elastic/engine.sh: evaluation harness; run eval/siem/run.sh (or set SIMPLE_EVENTS_EVAL=1)" >&2
  exit 2
fi

skip() {
  echo "elastic/engine.sh: $1" >&2
  cat >&2 <<EOF
The Elastic engine needs Elasticsearch and Kibana $ELASTICSEARCH_VERSION and local copies of the pinned packages.
The simplest way is one command: ES_PASSWORD=<choose one> eval/siem/elastic/run-elastic.sh (see README.md).
EOF
  exit 3
}
[ -n "${ES_URL:-}" ] || skip "ES_URL is not set"
[ "$mode" = emulated ] || [ -n "${KIBANA_URL:-}" ] || skip "KIBANA_URL is not set"
[ -n "${ELASTIC_PKG_DIR:-}" ] || skip "ELASTIC_PKG_DIR is not set"
command -v curl >/dev/null || skip "curl is not installed"

curl_es() {
  local opts=(-s -m 30)
  [ "${ES_INSECURE:-0}" = 1 ] && opts+=(-k)
  if [ -n "${ES_PASSWORD:-}" ]; then
    # Credentials go to curl on stdin, not the command line, so they never show in a process listing.
    printf 'user = "%s:%s"\n' "${ES_USER:-elastic}" "$ES_PASSWORD" | curl "${opts[@]}" -K - "$@"
  else
    curl "${opts[@]}" "$@"
  fi
}
version_of() { python3 -I -c 'import json,sys
try:
  d=json.load(sys.stdin); print(d["version"]["number"])
except Exception: print("")'; }
es_version="$(curl_es "$ES_URL/" | version_of)"
[ -n "$es_version" ] || skip "no Elasticsearch answered at ES_URL (or the credentials were refused)"
kb_version=""
if [ "$mode" = kibana ]; then
  kb_version="$(curl_es "$KIBANA_URL/api/status" | version_of)"
  [ -n "$kb_version" ] || skip "no Kibana answered at KIBANA_URL (or the credentials were refused)"
fi

sha() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
pinned=true
mismatch=()
[ "$es_version" = "$ELASTICSEARCH_VERSION" ] || { pinned=false; mismatch+=("Elasticsearch $es_version (pinned $ELASTICSEARCH_VERSION)"); }
[ "$mode" = emulated ] || [ "$kb_version" = "$ELASTICSEARCH_VERSION" ] || { pinned=false; mismatch+=("Kibana $kb_version (pinned $ELASTICSEARCH_VERSION)"); }
for k in AWS OKTA GCP GITHUB GOOGLE_WORKSPACE RULES; do
  name_var="${k}_PKG"; sum_var="${k}_PKG_SHA256"
  f="$ELASTIC_PKG_DIR/${!name_var}.zip"
  [ -f "$f" ] || skip "missing $f"
  s="$(sha "$f")"
  [ "$s" = "${!sum_var}" ] || { pinned=false; mismatch+=("${!name_var}.zip sha256 $s (pinned ${!sum_var})"); }
done
if [ "$pinned" != true ] && [ "${SIEM_ALLOW_UNPINNED:-0}" != 1 ]; then
  printf 'elastic/engine.sh: inputs differ from the pins in elastic/pins.env:\n' >&2
  printf '  %s\n' "${mismatch[@]}" >&2
  echo "Set SIEM_ALLOW_UNPINNED=1 to run anyway; the results will say so." >&2
  exit 4
fi

rm -rf "$work"
mkdir -p "$work"
work="$(cd "$work" && pwd)"
cd "$work"
: > steps.tsv
step() {
  local name="$1"; shift
  local t0 t1
  t0="$(date +%s.%N)"
  "$@"
  t1="$(date +%s.%N)"
  local cmd="$*"
  cmd="${cmd//$events/\$WORK/events.jsonl}"
  cmd="${cmd//$work/\$WORK/runs/elastic}"
  cmd="${cmd//$ELASTIC_PKG_DIR/\$ELASTIC_PKG_DIR}"
  cmd="${cmd//$siem/eval/siem}"
  [ -n "${hist_bin:-}" ] && cmd="${cmd//$hist_bin/simple-events}"
  printf '%s\t%s\t%s\n' "$name" "$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.3f", b-a}')" "$cmd" >> steps.tsv
}

history_cmd=""
night_start=""; night_end=""
if [ "$mode" = emulated ]; then
  ns="${ES_NAMESPACE:-evalsiem}"
  step ingest python3 -I "$here/ingest.py" "$ELASTIC_PKG_DIR" "$events" "$ns" "$work/ingest.json"
  step rules python3 -I "$here/rules.py" "$ELASTIC_PKG_DIR/$RULES_PKG.zip" "$siem/eventids.py" "$ns" \
    "$work/alerts.jsonl" "$work/rules.json"
  if [ "${ES_KEEP:-0}" != 1 ]; then
    for ds in aws.cloudtrail okta.system gcp.audit github.audit google_workspace.login google_workspace.admin; do
      curl_es -X DELETE "$ES_URL/_data_stream/logs-$ds-$ns" > /dev/null || true
    done
  fi
else
  ns=default
  # The night's window, its source mix and daily volume, read from the records themselves.
  read -r auto_start auto_end hist_n hist_mix < <(python3 -I - "$events" <<'PY'
import collections, datetime, json, sys
def ts(r):
    for k in ("eventTime", "timestamp", "published"):
        if isinstance(r.get(k), str):
            return datetime.datetime.fromisoformat(r[k].replace("Z", "+00:00"))
    if isinstance((r.get("id") or {}).get("time"), str):
        return datetime.datetime.fromisoformat(r["id"]["time"].replace("Z", "+00:00"))
    for k in ("@timestamp", "created_at"):
        if isinstance(r.get(k), (int, float)):
            return datetime.datetime.fromtimestamp(r[k] / 1000, datetime.timezone.utc)
    return None
def src(r):
    if "eventSource" in r: return "aws"
    if "insertId" in r: return "gcp"
    if "uuid" in r and "eventType" in r: return "okta"
    if "_document_id" in r: return "github"
    if r.get("kind") == "admin#reports#activity": return "workspace"
    return None
times, mix, n = [], collections.Counter(), 0
for line in open(sys.argv[1], encoding="utf-8"):
    if not line.strip(): continue
    r = json.loads(line); n += 1
    t = ts(r)
    if t: times.append(t)
    s = src(r)
    if s: mix[s] += 1
lo = min(times).replace(minute=0, second=0, microsecond=0)
hi = max(times)
hi = hi.replace(minute=0, second=0, microsecond=0) + (datetime.timedelta(hours=1) if hi.minute or hi.second or hi.microsecond else datetime.timedelta())
days = (hi - lo).total_seconds() / 86400
f = lambda d: d.strftime("%Y-%m-%dT%H:%M:%SZ")
print(f(lo), f(hi), round(n / days * 15), ",".join(f"{k}={v / n:.3f}" for k, v in sorted(mix.items())))
PY
)
  night_start="${NIGHT_START:-$auto_start}"
  night_end="${NIGHT_END:-$auto_end}"

  step setup-install python3 -I "$here/setup.py" "$ELASTIC_PKG_DIR" "$work/setup.json" install

  # Start from empty data streams and no alerts, so a second run on the same stack is not mixed with the first.
  for ds in aws.cloudtrail okta.system gcp.audit github.audit google_workspace.login google_workspace.admin; do
    curl_es -X DELETE "$ES_URL/_data_stream/logs-$ds-$ns" > /dev/null || true
  done
  curl_es -X POST "$ES_URL/.alerts-security.alerts-default/_delete_by_query?refresh=true&ignore_unavailable=true" \
    -H 'Content-Type: application/json' -d '{"query":{"match_all":{}}}' > /dev/null || true

  history="${ELASTIC_HISTORY:-}"
  if [ -z "$history" ]; then
    hist_bin="${SIMPLE_EVENTS_BIN:-$(dirname "$events")/simple-events}"
    [ -x "$hist_bin" ] || skip "no simple-events binary for the history weeks (set SIMPLE_EVENTS_BIN or ELASTIC_HISTORY)"
    history="$work/history.jsonl"
    hist_args=(generate -n "$hist_n" --seed 2 --days 15 --end "$night_start" --scenarios none --sources "$hist_mix")
    step history "$hist_bin" "${hist_args[@]}" -o "$history"
    history_cmd="simple-events ${hist_args[*]} -o \$WORK/runs/elastic/history.jsonl"
  fi
  if [ "$history" != none ]; then
    step ingest-history python3 -I "$here/ingest.py" --fleet "$ELASTIC_PKG_DIR" "$history" "$ns" "$work/ingest-history.json"
    step ingest-night python3 -I "$here/ingest.py" --fleet --append "$ELASTIC_PKG_DIR" "$events" "$ns" "$work/ingest.json"
  else
    step ingest-night python3 -I "$here/ingest.py" --fleet "$ELASTIC_PKG_DIR" "$events" "$ns" "$work/ingest.json"
  fi
  # Rules are enabled only now, after the data is in: an enabled rule also runs on its live schedule, and that must
  # not see the replayed records as new.
  step setup-enable python3 -I "$here/setup.py" "$ELASTIC_PKG_DIR" "$work/setup.json" enable
  step detect python3 -I "$here/detect.py" "$work/setup.json" "$siem/eventids.py" "$events" "$night_start" "$night_end" \
    "$work/alerts.jsonl" "$work/detect.json"
fi

python3 -I - "$es_version" "$kb_version" "$pinned" "$events" "$mode" "$night_start" "$night_end" "$history_cmd" <<PY > engine.json
import json, os, sys
es_version, kb_version, pinned, events, mode, start, end, history_cmd = sys.argv[1:]
steps = []
for line in open("steps.tsv", encoding="utf-8"):
    name, secs, cmd = line.rstrip("\n").split("\t", 2)
    steps.append({"step": name, "seconds": float(secs), "command": cmd})
ingest = json.load(open("ingest.json", encoding="utf-8"))
out = {
    "engine": "elastic", "mode": mode, "events": events,
    "versions": {"elasticsearch": es_version, "kibana": kb_version or None, "aws": "$AWS_PKG", "okta": "$OKTA_PKG",
                 "gcp": "$GCP_PKG", "github": "$GITHUB_PKG", "google_workspace": "$GOOGLE_WORKSPACE_PKG",
                 "rules": "$RULES_PKG", "pinned": pinned == "true"},
    "steps": steps,
    "pipeline_errors": {ds: {k: v.get(k) for k in ("records", "documents", "indexed", "duplicates_dropped",
                                                    "bulk_rejected", "pipeline_errors", "error_samples")}
                        for ds, v in ingest["datastreams"].items()},
}
if mode == "emulated":
    rules = json.load(open("rules.json", encoding="utf-8"))
    out["note"] = "fallback: our own KQL translation, each query and eql rule run once over the whole night"
    out["rules"] = {k: rules[k] for k in ("rules_in_package", "rules_for_these_sources", "by_type", "evaluated",
                                          "fired", "alerts", "errors", "truncated", "missing_original")}
    out["rules_not_evaluated"] = {k: v["count"] for k, v in rules["not_evaluated"].items()}
else:
    setup = json.load(open("setup.json", encoding="utf-8"))
    detect = json.load(open("detect.json", encoding="utf-8"))
    out["window"] = {"start": start, "end": end}
    out["history"] = history_cmd or os.environ.get("ELASTIC_HISTORY", "")
    if os.path.exists("ingest-history.json"):
        h = json.load(open("ingest-history.json", encoding="utf-8"))
        out["history_ingest"] = {ds: {k: v.get(k) for k in ("records", "documents", "pipeline_errors")}
                                 for ds, v in h["datastreams"].items()}
    out["setup"] = {k: setup.get(k) for k in ("packages", "prebuilt_rules_package", "prebuilt_rules_installed",
                                              "rules_for_these_sources", "enabled", "not_enabled_machine_learning",
                                              "enable_errors")}
    out["backfill"] = detect["backfill"]
    out["detect"] = detect["summary"]
    out["rules"] = [{k: p.get(k) for k in ("name", "rule_id", "type", "interval", "from", "max_signals",
                                           "building_block", "runs_scheduled", "executions", "outcomes",
                                           "error_messages", "engine_status", "engine_messages", "alerts")}
                    for p in detect["per_rule"]]
json.dump(out, sys.stdout, indent=1)
PY
echo "elastic ($mode): $(wc -l < alerts.jsonl | tr -d ' ') alert-event lines in $work/alerts.jsonl" >&2
