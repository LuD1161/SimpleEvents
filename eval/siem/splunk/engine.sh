#!/usr/bin/env bash
# Splunk engine for the SIEM harness. It sets up Splunk Enterprise the way a security team would for these log
# sources, sends it the night run.sh generated, and runs Splunk's published ESCU detections on their own schedule.
#
#   engine.sh EVENTS TRUTH WORKDIR [MODE]      MODE: addons (default) | noaddons
#
#   addons    Splunk + CIM with data model acceleration + the Splunkbase add-ons for AWS, Okta, Google Workspace,
#             Google Cloud and GitHub + the ESCU app. The add-ons and the current CIM need a Splunkbase login to
#             download, so they come from SPLUNK_ADDONS_DIR; without them the mode reports "skipped: needs <files>".
#   noaddons  the same without the vendor add-ons, and with the public CIM 5.0.1. Detections see only the fields
#             Splunk extracts from JSON by itself. It proves the pipeline and shows what the add-ons change; it is
#             not how a team would run Splunk.
#
# Writes WORKDIR/alerts.jsonl ({alert, rule, level, event_id} per line; TTP and Anomaly detections),
# WORKDIR/alerts_hunting.jsonl (Hunting detections, same format, scored apart), WORKDIR/detections.json (per saved
# search: dispatches, result rows, errors; per alert: its row and number of events), WORKDIR/ingest.json,
# WORKDIR/extraction.json and WORKDIR/engine.json. Exit 3: a prerequisite is missing (reported as skipped). Exit 4:
# inputs differ from the pins, or the container is not usable. Exit 5: ingest failed.
#
# Environment:
#   ESCU_DIR          directory filled by eval/siem/splunk/fetch.sh (ESCU app and public CIM packages)
#   SPLUNK_PASSWORD   admin password of the eval container; given to curl and the Python helpers on stdin or in
#                     their environment, never on a command line, never written to any output
#   SPLUNK_HEC_TOKEN  HEC token of the eval container (a new UUID); passed in the environment only
#   SPLUNK_ADDONS_DIR mode addons: the Splunkbase files listed in pins.env, under their Splunkbase file names
#   SPLUNK_KEEP=1     keep the container this run started (by default it is removed with its data at the end)
#   SPLUNK_WORKERS    parallel searches (default 8)
#   SIEM_ALLOW_UNPINNED=1  run with packages that differ from the pins anyway (recorded as unpinned)
#
# TRUTH is not read for detection; only its sha256 is recorded.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
siem="$(dirname "$here")"
. "$here/pins.env"

usage="usage: engine.sh EVENTS TRUTH WORKDIR [MODE]"
events="$(cd "$(dirname "${1:?$usage}")" && pwd)/$(basename "$1")"
truth="${2:?$usage}"
work="${3:?$usage}"
mode="${4:-addons}"
case "$mode" in addons|noaddons) ;; *) echo "splunk/engine.sh: unknown mode '$mode' (addons, noaddons)" >&2; exit 2 ;; esac
if [ "${SIMPLE_EVENTS_EVAL:-}" != 1 ]; then
  echo "splunk/engine.sh: evaluation harness; run eval/siem/run.sh (or set SIMPLE_EVENTS_EVAL=1)" >&2
  exit 2
fi
index=simple_events_eval

skip() {
  echo "splunk/engine.sh: skipped: $1" >&2
  cat >&2 <<EOF
The Splunk engine runs Splunk Enterprise $SPLUNK_IMAGE in Docker with packages you fetch once:
  eval/siem/splunk/fetch.sh DIR; export ESCU_DIR=DIR     (ESCU $ESCU_VERSION and the public CIM, from GitHub)
  SPLUNK_PASSWORD=...  SPLUNK_HEC_TOKEN=<a new UUID>      (your choice; used for the eval container only)
  SPLUNK_ADDONS_DIR=DIR                                    (mode addons: the Splunkbase files in pins.env)
EOF
  exit 3
}
[ -n "${ESCU_DIR:-}" ] || skip "needs ESCU_DIR"
[ -n "${SPLUNK_PASSWORD:-}" ] || skip "needs SPLUNK_PASSWORD"
[ -n "${SPLUNK_HEC_TOKEN:-}" ] || skip "needs SPLUNK_HEC_TOKEN"
command -v docker >/dev/null || skip "needs docker"
command -v curl >/dev/null || skip "needs curl"
sha() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }

pinned=true
mismatch=()
check_pin() {  # file want-sha label
  [ -f "$1" ] || skip "needs $(basename "$1") in ESCU_DIR (run fetch.sh)"
  local got; got="$(sha "$1")"
  [ "$got" = "$2" ] || { pinned=false; mismatch+=("$3: sha256 $got, pinned $2"); }
}
check_pin "$ESCU_DIR/$ESCU_FILE" "$ESCU_SHA256" "ESCU package"
packages=("DA-ESS-ContentUpdate|$ESCU_VERSION|$ESCU_DIR/$ESCU_FILE|$ESCU_SHA256")
if [ "$mode" = noaddons ]; then
  check_pin "$ESCU_DIR/$CIM_PUBLIC_FILE" "$CIM_PUBLIC_SHA256" "public CIM package"
  packages+=("Splunk_SA_CIM|$CIM_PUBLIC_VERSION|$ESCU_DIR/$CIM_PUBLIC_FILE|$CIM_PUBLIC_SHA256")
else
  [ -n "${SPLUNK_ADDONS_DIR:-}" ] || SPLUNK_ADDONS_DIR=/nonexistent
  need=()
  while IFS='|' read -r app id ver file want; do
    [ -n "$app" ] || continue
    f="$SPLUNK_ADDONS_DIR/$file"
    if [ ! -f "$f" ]; then need+=("$file (Splunkbase app $id, $app $ver)"); continue; fi
    got="$(sha "$f")"
    if [ -z "$want" ]; then pinned=false; mismatch+=("$file: sha256 $got is not pinned yet (copy it into pins.env)")
    elif [ "$got" != "$want" ]; then pinned=false; mismatch+=("$file: sha256 $got, pinned $want"); fi
    packages+=("$app|$ver|$f|$got")
  done <<< "$SPLUNKBASE_ADDONS"
  if [ "${#need[@]}" -gt 0 ]; then
    printf -v list '%s; ' "${need[@]}"
    skip "needs ${list%; } in SPLUNK_ADDONS_DIR"
  fi
fi
if [ "$pinned" != true ] && [ "${SIEM_ALLOW_UNPINNED:-0}" != 1 ]; then
  printf 'splunk/engine.sh: inputs differ from the pins in splunk/pins.env:\n' >&2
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
  cmd="${STEP_CMD:-$*}"
  cmd="${cmd//$events/\$WORK/events.jsonl}"
  cmd="${cmd//$work/\$WORK/runs/splunk/$mode}"
  cmd="${cmd//$ESCU_DIR/\$ESCU_DIR}"
  [ -n "${SPLUNK_ADDONS_DIR:-}" ] && cmd="${cmd//$SPLUNK_ADDONS_DIR/\$SPLUNK_ADDONS_DIR}"
  cmd="${cmd//$siem/eval/siem}"
  printf '%s\t%s\t%s\n' "$name" "$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.3f", b-a}')" "$cmd" >> steps.tsv
}

# --- container: unique name, free localhost ports ------------------------------------------------------------------
avail_kb="$(awk '/MemAvailable/ {print $2}' /proc/meminfo 2>/dev/null || echo 0)"
if [ -n "${SPLUNK_CONTAINER:-}" ]; then
  # A container you started yourself from docker-compose.yml (or kept with SPLUNK_KEEP=1): used as is, never removed.
  container="$SPLUNK_CONTAINER"
  port_of() { docker port "$container" "$1/tcp" | head -n1 | sed 's/.*://'; }
  p_web="$(port_of 8000)"; p_hec="$(port_of 8088)"; p_mgmt="$(port_of 8089)"
  [ -n "$p_mgmt" ] && [ -n "$p_hec" ] || { echo "splunk/engine.sh: container $container has no published ports" >&2; exit 4; }
  started=no
else
  read -r p_web p_hec p_mgmt < <(python3 -I -c 'import socket
ss=[socket.socket() for _ in range(3)]
[s.bind(("127.0.0.1",0)) for s in ss]
print(*[s.getsockname()[1] for s in ss]); [s.close() for s in ss]')
  export SE_SPLUNK_NAME="se-splunk-eval-$$" SE_SPLUNK_WEB_PORT="$p_web" SE_SPLUNK_HEC_PORT="$p_hec" \
    SE_SPLUNK_MGMT_PORT="$p_mgmt" SE_SPLUNK_MEM="${SE_SPLUNK_MEM:-3500m}"
  container="$SE_SPLUNK_NAME"
  if [ "$avail_kb" -gt 0 ] && [ "$avail_kb" -lt 3800000 ]; then
    echo "splunk/engine.sh: only $((avail_kb / 1024)) MB of memory available; the container is capped at 3.5 GB" >&2
    exit 4
  fi
  started=yes
fi
compose=(docker compose -p "$container" -f "$here/docker-compose.yml")
base="https://127.0.0.1:$p_mgmt"
hec="http://127.0.0.1:$p_hec/services/collector/event"
teardown() {
  if [ "$started" != yes ]; then
    return 0
  elif [ "${SPLUNK_KEEP:-0}" = 1 ]; then
    echo "splunk/engine.sh: keeping container $container (web UI 127.0.0.1:$p_web, REST 127.0.0.1:$p_mgmt);" \
      "reuse it with SPLUNK_CONTAINER=$container" >&2
  else
    "${compose[@]}" down -v >/dev/null 2>&1 || true
  fi
}
trap teardown EXIT
if [ "$started" = yes ]; then
  STEP_CMD="docker compose -p se-splunk-eval-<pid> -f eval/siem/splunk/docker-compose.yml up -d" \
    step compose_up "${compose[@]}" up -d
fi
image="$(docker inspect --format '{{.Config.Image}}' "$container")"
if [ "$image" != "splunk/splunk:$SPLUNK_IMAGE" ]; then
  pinned=false; mismatch+=("container image $image (pinned splunk/splunk:$SPLUNK_IMAGE)")
  [ "${SIEM_ALLOW_UNPINNED:-0}" = 1 ] || { echo "splunk/engine.sh: image $image is not the pinned one" >&2; exit 4; }
fi

# The admin password goes to curl on stdin, so it never shows in a process listing.
rest() { printf 'user = "admin:%s"\n' "$SPLUNK_PASSWORD" | curl -sk -m 120 -K - "$@"; }
wait_healthy() {  # the first start checks every installed file and can take many minutes on a slow disk; wait up to 60
  local i
  for i in $(seq 1 360); do
    # splunkd is up when its REST API answers the admin login (Docker's health status lags and times out on a
    # loaded machine).
    rest -o /dev/null -w '%{http_code}' "$base/services/server/info" 2>/dev/null | grep -q 200 && return 0
    sleep 10
  done
  echo "splunk/engine.sh: splunkd in $container did not answer within 60 minutes" >&2
  return 1
}
step wait_healthy wait_healthy
splunk_version="$(rest "$base/services/server/info?output_mode=json" | python3 -I -c 'import json,sys
try: print(json.load(sys.stdin)["entry"][0]["content"]["version"])
except Exception: print("")')"
[ -n "$splunk_version" ] || { echo "splunk/engine.sh: the REST API did not answer (or refused SPLUNK_PASSWORD)" >&2; exit 4; }

# --- apps and configuration ----------------------------------------------------------------------------------------
install_apps() {
  local p app ver file
  for p in "${packages[@]}"; do
    IFS='|' read -r app ver file _ <<< "$p"
    if docker exec "$container" test -d "/opt/splunk-etc/apps/$app"; then
      # A reused container: the app must already be the pinned version.
      docker exec "$container" grep -qE "^version *= *$ver\$" "/opt/splunk-etc/apps/$app/default/app.conf" || {
        echo "splunk/engine.sh: $app in $container is not version $ver" >&2; return 1; }
      continue
    fi
    docker cp "$file" "$container:/tmp/pkg.tgz"
    # Every package unpacks to one top folder; the public CIM's folder is named after its repository, so the
    # content always goes into a folder named after the app id (the container is new: the folder does not exist).
    # Unpacked as the splunk user, so no change of owner is needed (a recursive chown on Docker's overlay storage
    # copies every file it touches).
    docker exec "$container" mkdir "/opt/splunk-etc/apps/$app"
    docker exec "$container" tar xzf /tmp/pkg.tgz -C "/opt/splunk-etc/apps/$app" --strip-components=1 --no-same-owner
    docker exec -u root "$container" rm -f /tmp/pkg.tgz
  done
  # The team's edits: ESCU data-source macros point at the index; CIM searches that index and accelerates the data
  # models the selected detections read (CIM setup page: indexes and acceleration per data model).
  docker exec "$container" mkdir -p /opt/splunk-etc/apps/DA-ESS-ContentUpdate/local /opt/splunk-etc/apps/Splunk_SA_CIM/local
  docker cp "$here/escu_local_macros.conf" "$container:/opt/splunk-etc/apps/DA-ESS-ContentUpdate/local/macros.conf"
  python3 -I - "$here/escu_selected.json" "$index" > "$work/cim_local.conf" <<'PY'
import json, sys
sel = json.load(open(sys.argv[1], encoding="utf-8"))
dm, mac = [], []
for m in sel["datamodels"]:
    dm.append(f"[{m}]\nacceleration = true\nacceleration.earliest_time = -1y\n")
    mac.append(f"[cim_{m}_indexes]\ndefinition = (index={sys.argv[2]})\n")
print("#datamodels.conf\n" + "\n".join(dm) + "#macros.conf\n" + "\n".join(mac))
PY
  awk '/^#datamodels.conf/{f="dm"; next} /^#macros.conf/{f="mac"; next} {print > ("'"$work"'/cim_" f ".conf")}' "$work/cim_local.conf"
  docker cp "$work/cim_dm.conf" "$container:/opt/splunk-etc/apps/Splunk_SA_CIM/local/datamodels.conf"
  docker cp "$work/cim_mac.conf" "$container:/opt/splunk-etc/apps/Splunk_SA_CIM/local/macros.conf"
  docker exec -u root "$container" chown splunk:splunk /opt/splunk-etc/apps/DA-ESS-ContentUpdate/local/macros.conf \
    /opt/splunk-etc/apps/Splunk_SA_CIM/local/datamodels.conf /opt/splunk-etc/apps/Splunk_SA_CIM/local/macros.conf
  rest "$base/services/data/indexes" -d "name=$index" -d "frozenTimePeriodInSecs=315360000" >/dev/null || true
  docker exec "$container" /opt/splunk/bin/splunk restart >/dev/null 2>&1 || true
  wait_healthy
  # splunkd answers before the HEC listener binds. Probe until it takes an event (into main, never into $index).
  local i resp
  for i in $(seq 1 300); do
    resp="$(printf '{"event":"probe","index":"main","sourcetype":"se:probe"}' \
      | curl -sm 5 -H @<(printf 'Authorization: Splunk %s\n' "$SPLUNK_HEC_TOKEN") -d @- "$hec" 2>/dev/null || true)"
    case "$resp" in *Success*) return 0;; esac
    sleep 2
  done
  echo "splunk/engine.sh: HEC did not accept events within 10 min of the restart" >&2
  return 1
}
STEP_CMD="install ${packages[*]%%|*}; ESCU local/macros.conf from escu_local_macros.conf; CIM acceleration and index macros; create index $index; restart" \
  step install install_apps

# The installed ESCU app must yield the committed selection, or the selection no longer matches the pin.
docker cp "$container:/opt/splunk-etc/apps/DA-ESS-ContentUpdate" "$work/escu_app" >/dev/null
python3 -I "$here/select_escu.py" --app "$work/escu_app" --out "$work/escu_selected.json"
if ! cmp -s "$work/escu_selected.json" "$here/escu_selected.json"; then
  echo "splunk/engine.sh: the installed ESCU app gives a different selection than escu_selected.json" >&2
  exit 4
fi
rm -rf "$work/escu_app"

count() { rest "$base/services/search/jobs" -d output_mode=json -d exec_mode=oneshot -d earliest_time=0 \
  --data-urlencode "search=| tstats count where index=$index" | python3 -I -c 'import json,sys
try: print(int(json.load(sys.stdin)["results"][0]["count"]))
except Exception: print(-1)'; }
# Refuse to add a second copy of the night to an index that already holds events: every count would double.
existing="$(count)"
if [ "$existing" != 0 ]; then
  echo "splunk/engine.sh: index $index in $container is not empty ($existing events, -1 = unknown); use a new container" >&2
  exit 4
fi
# --- ingest, the way each add-on input delivers records --------------------------------------------------------------
export SPLUNK_PASSWORD SPLUNK_HEC_TOKEN
if ! step ingest python3 -I "$here/addon_inputs.py" --events "$events" --index "$index" --hec "$hec" \
     --report "$work/ingest.json"; then
  echo "splunk/engine.sh: ingest failed" >&2
  exit 5
fi
sent="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["events_sent"])' "$work/ingest.json")"

settle() {  # HEC indexes asynchronously; wait until every sent event is searchable
  local i n
  for i in $(seq 1 120); do
    n="$(count)"
    [ "$n" = "$sent" ] && return 0
    sleep 5
  done
  echo "splunk/engine.sh: index holds $n events, $sent were sent" >&2
  return 1
}
STEP_CMD="wait until the index holds every sent event" step settle settle

# --- data model acceleration: wait until the summaries cover the night ---------------------------------------------
accel() {
  # Done when, for every accelerated model, the summaries hold every event the model holds (tstats with
  # summariesonly=true counts as many events as with summariesonly=false). The summarization status endpoint's
  # summary.complete stayed 0 on 9.4.1 while the summaries were full, so the counts are compared instead.
  local i m all sum dms ok
  dms="$(python3 -I -c 'import json,sys; print(" ".join(json.load(open(sys.argv[1]))["datamodels"]))' "$here/escu_selected.json")"
  tcount() { rest "$base/services/search/jobs" -d output_mode=json -d exec_mode=oneshot -d earliest_time=0 \
    --data-urlencode "search=| tstats summariesonly=$2 count from datamodel=$1" | python3 -I -c 'import json,sys
try: print(int(json.load(sys.stdin)["results"][0]["count"]))
except Exception: print(-1)'; }
  for i in $(seq 1 120); do
    ok=yes
    printf '{' > "$work/acceleration.json"
    for m in $dms; do
      all="$(tcount "$m" false)"; sum="$(tcount "$m" true)"
      printf '"%s": {"events_in_model": %s, "events_summarised": %s}, ' "$m" "$all" "$sum" >> "$work/acceleration.json"
      { [ "$all" -ge 0 ] && [ "$sum" = "$all" ]; } || ok=no
    done
    printf '"done": %s}\n' "$([ $ok = yes ] && echo true || echo false)" >> "$work/acceleration.json"
    [ "$ok" = yes ] && return 0
    sleep 30
  done
  echo "splunk/engine.sh: data model summaries not complete after 60 min: $(cat "$work/acceleration.json")" >&2
  return 0  # summariesonly=false in ESCU: unsummarised data is still searched; the state is recorded
}
STEP_CMD="wait for data model acceleration (admin/summarization)" step acceleration accel

# --- extraction report and detections -------------------------------------------------------------------------------
step extraction python3 -I "$here/extraction.py" --base-url "$base" --index "$index" --out "$work/extraction.json"
step detections python3 -I "$here/splunk_detections.py" --selected "$here/escu_selected.json" --index "$index" \
  --eventids "$siem/eventids.py" --base-url "$base" --workers "${SPLUNK_WORKERS:-8}" \
  --out "$work/alerts.jsonl" --out-hunting "$work/alerts_hunting.jsonl" --detail "$work/detections.json"

printf '%s\n' "${packages[@]}" > "$work/packages.txt"
printf '%s\n' ${mismatch[@]+"${mismatch[@]}"} > "$work/mismatch.txt"
python3 -I - "$mode" "$splunk_version" "$image" "$pinned" "$(sha "$events")" "$(sha "$truth")" <<'PY' > engine.json
import json, sys
mode, splunk_version, image, pinned, ev_sha, truth_sha = sys.argv[1:7]
steps = []
for line in open("steps.tsv", encoding="utf-8"):
    name, secs, cmd = line.rstrip("\n").split("\t", 2)
    steps.append({"step": name, "seconds": float(secs), "command": cmd})
pk = {}
for line in open("packages.txt", encoding="utf-8"):
    app, ver, path, sha = line.rstrip("\n").split("|")
    pk[app] = {"version": ver, "file": path.rsplit("/", 1)[-1], "sha256": sha}
det = json.load(open("detections.json", encoding="utf-8"))
ss = det["searches"]
json.dump({
    "engine": "splunk", "mode": mode,
    "versions": {"splunk": splunk_version, "image": image, "pinned": pinned == "true", "packages": pk,
                 "unpinned_because": [l for l in open("mismatch.txt", encoding="utf-8").read().splitlines() if l]},
    "events_sha256": ev_sha, "truth_sha256": truth_sha,
    "steps": steps,
    "ingest": json.load(open("ingest.json", encoding="utf-8")),
    "acceleration": json.load(open("acceleration.json", encoding="utf-8")),
    "detections": {
        "selected": sum(1 for s in ss if s["role"] == "detection") + len(det["cannot_be_enabled"]),
        "support_searches": sum(1 for s in ss if s["role"] == "support"),
        "by_type": {t: sum(1 for s in ss if s["type"] == t) for t in ("TTP", "Anomaly", "Hunting")},
        "cannot_be_enabled": det["cannot_be_enabled"],
        "scheduled_firings": det["scheduled_firings"], "dispatches": det["dispatches"],
        "firings_skipped_no_events": det["skipped_no_events"], "firing_groups": det["firing_groups"],
        "search_errors": sum(s["errors"] for s in ss),
        "searches_with_errors": sorted(s["title"] for s in ss if s["errors"]),
        "fired": sorted(s["title"] for s in ss if s["role"] == "detection" and s["fired"]),
        "alerts_ttp_anomaly": det["alerts_main"], "alerts_hunting": det["alerts_hunting"],
        "alerts_unmapped": det["alerts_unmapped"], "seconds": det["seconds"]},
    "extraction": json.load(open("extraction.json", encoding="utf-8")),
}, sys.stdout, indent=1)
PY
echo "splunk: $(wc -l < alerts.jsonl | tr -d ' ') alert-event lines in $work/alerts.jsonl" >&2
