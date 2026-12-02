#!/usr/bin/env bash
# pySigma engine for the SIEM harness: SigmaHQ and Suzaku rules converted with sigma-cli's library (pySigma) and the
# official Splunk or Elasticsearch backend, exactly as published (no rule edits, no field mappings of our own), then
# run as queries in a live SIEM. Called by eval/siem/run.sh, once per mode listed in ./modes.
#
#   engine.sh EVENTS TRUTH WORKDIR [MODE]      MODE: elastic (default) or splunk
#
# Writes WORKDIR/alerts.jsonl ({alert, rule, rule_id, repo, level, event_id} per line), WORKDIR/conversion/ (per rule:
# converted or failed and why, per backend and pipeline; the savedsearches.conf and Kibana rule NDJSON a team would
# deploy), WORKDIR/queries.json (per rule: hits, errors, seconds) and WORKDIR/engine.json. TRUTH is accepted for the
# common engine interface and is not read.
#
# Needs, from the environment (no network access except to the SIEM; see README.md and fetch.sh):
#   PYSIGMA_VENV      virtualenv with requirements.txt installed (fetch.sh creates it)
#   SIGMA_DIR, SUZAKU_DIR   rule checkouts at the pinned commits
#   mode elastic:     ES_URL, ES_USER (default elastic), ES_PASSWORD, ES_INSECURE=1; ELASTIC_PKG_DIR with the package
#                     archives pinned in ../elastic/pins.env. The night is loaded with ../elastic/ingest.py into the
#                     namespace ES_NAMESPACE (default sigmapysigma), whose data streams are deleted at the start and at
#                     the end (ES_KEEP=1 keeps them).
#   mode splunk:      SPLUNK_URL (default https://127.0.0.1:18089), SPLUNK_USER (default admin), SPLUNK_PASSWORD, and
#                     SPLUNK_INDEX (default simple_events_eval): an index the Splunk engine already filled with this
#                     night. The engine checks that the index holds exactly the event ids of EVENTS before it runs.
#   SIEM_ALLOW_UNPINNED=1   run with other versions anyway (recorded as unpinned in the results)
# Credentials are read from the environment only, never printed and never written to any output.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
siem="$(dirname "$here")"
. "$here/pins.env"

usage="usage: engine.sh EVENTS TRUTH WORKDIR [MODE]"
events="$(cd "$(dirname "${1:?$usage}")" && pwd)/$(basename "$1")"
truth="${2:?$usage}"
work="${3:?$usage}"
mode="${4:-elastic}"
case "$mode" in elastic|splunk) ;; *) echo "sigma-pysigma/engine.sh: unknown mode '$mode' (elastic, splunk)" >&2; exit 2 ;; esac
if [ "${SIMPLE_EVENTS_EVAL:-}" != 1 ]; then
  echo "sigma-pysigma/engine.sh: evaluation harness; run eval/siem/run.sh (or set SIMPLE_EVENTS_EVAL=1)" >&2
  exit 2
fi

skip() {
  echo "sigma-pysigma/engine.sh ($mode): $1" >&2
  cat >&2 <<EOF
The pySigma engine needs local copies of its pinned inputs and a running SIEM:
  PYSIGMA_VENV, SIGMA_DIR, SUZAKU_DIR   (eval/siem/sigma-pysigma/fetch.sh DIR prints them)
  elastic: ES_URL, ES_PASSWORD, ELASTIC_PKG_DIR     splunk: SPLUNK_URL, SPLUNK_PASSWORD, SPLUNK_INDEX (filled)
EOF
  exit 3
}
for v in PYSIGMA_VENV SIGMA_DIR SUZAKU_DIR; do [ -n "${!v:-}" ] || skip "$v is not set"; done
py="$PYSIGMA_VENV/bin/python"
[ -x "$py" ] || skip "no python in $PYSIGMA_VENV"

# Credentials go to curl on stdin, never on a command line.
curl_auth() { # user password, then curl arguments
  local u="$1" p="$2"; shift 2
  if [ -n "$p" ]; then printf 'user = "%s:%s"\n' "$u" "$p" | curl -s -m 30 -K - "$@"; else curl -s -m 30 "$@"; fi
}
jget() { python3 -I -c 'import json,sys
try:
    d=json.load(sys.stdin)
    for k in sys.argv[1:]: d=d[int(k)] if isinstance(d,list) else d[k]
    print(d)
except Exception: print("")' "$@"; }

if [ "$mode" = elastic ]; then
  [ -n "${ES_URL:-}" ] || skip "ES_URL is not set"
  [ -n "${ELASTIC_PKG_DIR:-}" ] || skip "ELASTIC_PKG_DIR is not set"
  es_opts=(); [ "${ES_INSECURE:-0}" = 1 ] && es_opts+=(-k)
  siem_version="$(curl_auth "${ES_USER:-elastic}" "${ES_PASSWORD:-}" ${es_opts[@]+"${es_opts[@]}"} "$ES_URL/" | jget version number)"
  [ -n "$siem_version" ] || skip "no Elasticsearch answered at ES_URL (or the credentials were refused)"
else
  SPLUNK_URL="${SPLUNK_URL:-https://127.0.0.1:18089}"
  [ -n "${SPLUNK_PASSWORD:-}" ] || skip "SPLUNK_PASSWORD is not set"
  siem_version="$(curl_auth "${SPLUNK_USER:-admin}" "$SPLUNK_PASSWORD" -k "$SPLUNK_URL/services/server/info?output_mode=json" | jget entry 0 content version)"
  [ -n "$siem_version" ] || skip "no Splunk answered at SPLUNK_URL (or the credentials were refused)"
fi

# --- pins -----------------------------------------------------------------------------------------------------------
pkgs="$("$py" -I -c 'import importlib.metadata as m
for p in ("sigma-cli","pysigma","pysigma-backend-splunk","pysigma-backend-elasticsearch"):
    try: print(p, m.version(p))
    except Exception: print(p, "missing")')"
ver_of() { printf '%s\n' "$pkgs" | awk -v p="$1" '$1==p{print $2}'; }
commit_of() { git -C "$1" rev-parse HEAD 2>/dev/null || echo unknown; }
dirty_of() { git -C "$1" status --porcelain 2>/dev/null | wc -l | tr -d ' '; }
sigma_commit="$(commit_of "$SIGMA_DIR")"
suzaku_commit="$(commit_of "$SUZAKU_DIR")"
pinned=true
mismatch=()
chk() { [ "$2" = "$3" ] || { pinned=false; mismatch+=("$1 $2 (pinned $3)"); }; }
chk sigma-cli "$(ver_of sigma-cli)" "$SIGMA_CLI_VERSION"
chk pysigma "$(ver_of pysigma)" "$PYSIGMA_VERSION"
chk pysigma-backend-splunk "$(ver_of pysigma-backend-splunk)" "$PYSIGMA_BACKEND_SPLUNK_VERSION"
chk pysigma-backend-elasticsearch "$(ver_of pysigma-backend-elasticsearch)" "$PYSIGMA_BACKEND_ELASTICSEARCH_VERSION"
chk sigma "$sigma_commit" "$SIGMA_COMMIT"
chk suzaku "$suzaku_commit" "$SUZAKU_COMMIT"
chk "sigma local changes" "$(dirty_of "$SIGMA_DIR")" 0
chk "suzaku local changes" "$(dirty_of "$SUZAKU_DIR")" 0
if [ "$mode" = elastic ]; then
  . "$siem/elastic/pins.env"
  chk elasticsearch "$siem_version" "$ELASTICSEARCH_VERSION"
  for k in AWS OKTA GCP GITHUB GOOGLE_WORKSPACE; do
    n="${k}_PKG"; s="${k}_PKG_SHA256"; f="$ELASTIC_PKG_DIR/${!n}.zip"
    [ -f "$f" ] || skip "missing $f"
    chk "${!n}.zip" "$(sha256sum "$f" | cut -d' ' -f1)" "${!s}"
  done
else
  . "$siem/splunk/pins.env"
  chk splunk "$siem_version" "$SPLUNK_IMAGE"
fi
if [ "$pinned" != true ] && [ "${SIEM_ALLOW_UNPINNED:-0}" != 1 ]; then
  printf 'sigma-pysigma/engine.sh: inputs differ from the pins:\n' >&2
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
  local t0 t1 cmd
  t0="$(date +%s.%N)"
  "$@"
  t1="$(date +%s.%N)"
  cmd="$*"
  cmd="${cmd//$events/\$WORK/events.jsonl}"
  cmd="${cmd//$work/\$WORK/runs/sigma-pysigma/$mode}"
  cmd="${cmd//$PYSIGMA_VENV/\$PYSIGMA_VENV}"
  cmd="${cmd//$SIGMA_DIR/\$SIGMA_DIR}"
  cmd="${cmd//$SUZAKU_DIR/\$SUZAKU_DIR}"
  [ -n "${ELASTIC_PKG_DIR:-}" ] && cmd="${cmd//$ELASTIC_PKG_DIR/\$ELASTIC_PKG_DIR}"
  cmd="${cmd//$siem/eval/siem}"
  printf '%s\t%s\t%s\n' "$name" "$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.3f", b-a}')" "$cmd" >> steps.tsv
}

step convert "$py" -I "$here/convert.py" "$SIGMA_DIR" "$SUZAKU_DIR" "$work/conversion"

if [ "$mode" = elastic ]; then
  ns="${ES_NAMESPACE:-sigmapysigma}"
  cleanup() {
    [ "${ES_KEEP:-0}" = 1 ] && return 0
    for ds in aws.cloudtrail okta.system gcp.audit github.audit google_workspace.login google_workspace.admin; do
      curl_auth "${ES_USER:-elastic}" "${ES_PASSWORD:-}" ${es_opts[@]+"${es_opts[@]}"} -X DELETE \
        "$ES_URL/_data_stream/logs-$ds-$ns" > /dev/null || true
    done
  }
  trap cleanup EXIT
  step ingest python3 -I "$siem/elastic/ingest.py" "$ELASTIC_PKG_DIR" "$events" "$ns" "$work/ingest.json"
  step queries python3 -I "$here/run_queries.py" elastic "$work/conversion/lucene__none.json" "$siem/eventids.py" \
    "logs-*-$ns" "$work/alerts.jsonl" "$work/queries.json"
else
  index="${SPLUNK_INDEX:-simple_events_eval}"
  step check_index python3 -I "$here/check_splunk_index.py" "$events" "$siem/eventids.py" "$index" "$work/index_check.json"
  step queries python3 -I "$here/run_queries.py" splunk "$work/conversion/splunk__none.json" "$siem/eventids.py" \
    "$index" "$work/alerts.jsonl" "$work/queries.json"
fi

python3 -I - "$mode" "$siem_version" "$pinned" "$sigma_commit" "$suzaku_commit" "$pkgs" <<'PY' > engine.json
import json, os, sys
mode, siem_version, pinned, sigma, suzaku, pkgs = sys.argv[1:]
steps = []
for line in open("steps.tsv", encoding="utf-8"):
    name, secs, cmd = line.rstrip("\n").split("\t", 2)
    steps.append({"step": name, "seconds": float(secs), "command": cmd})
q = json.load(open("queries.json", encoding="utf-8"))
conv = json.load(open("conversion/summary.json", encoding="utf-8"))
out = {
    "engine": "sigma-pysigma", "mode": mode,
    "versions": dict({"siem": ("elasticsearch " if mode == "elastic" else "splunk ") + siem_version,
                      "sigma_commit": sigma, "suzaku_commit": suzaku, "pinned": pinned == "true"},
                     **{l.split()[0]: l.split()[1] for l in pkgs.splitlines()}),
    "steps": steps,
    "conversion": conv,
    "queries": {k: q[k] for k in ("index", "run", "fired", "alerts", "unmapped_hits", "seconds")},
    "query_errors": q["errors"][:50],
}
if "field_presence" in q:
    out["field_presence"] = q["field_presence"]
if os.path.exists("ingest.json"):
    ing = json.load(open("ingest.json", encoding="utf-8"))
    out["ingest"] = {ds: {k: v.get(k) for k in ("records", "documents", "indexed", "duplicates_dropped",
                                                 "bulk_rejected", "pipeline_errors")}
                     for ds, v in ing["datastreams"].items()}
if os.path.exists("index_check.json"):
    out["index_check"] = json.load(open("index_check.json", encoding="utf-8"))
json.dump(out, sys.stdout, indent=1)
PY
echo "sigma-pysigma/$mode: $(wc -l < alerts.jsonl | tr -d ' ') alert-event lines in $work/alerts.jsonl" >&2
