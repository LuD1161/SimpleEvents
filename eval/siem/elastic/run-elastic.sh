#!/usr/bin/env bash
# One command for the Elastic evaluation: start a local Elasticsearch and Kibana, fetch the pinned packages if they
# are missing, run eval/siem/run.sh with only the Elastic engine (it builds simple-events from this tree and
# generates the pinned night), and remove the stack again.
#
#   eval/siem/elastic/run-elastic.sh
#
# Environment:
#   ES_PASSWORD      password for the elastic superuser of the new stack. Default: a random one for this run only,
#                    held in memory and never printed.
#   ELASTIC_PKG_DIR  where the pinned package archives are (default ~/.cache/simple-events/elastic-packages). Missing
#                    ones are downloaded from the Elastic Package Registry; engine.sh checks every sha256.
#   OUT_DIR          where run.sh writes siem.json and siem.md (default: $WORK/results, so eval/results is untouched)
#   WORK             work directory (default: a new temporary directory)
#   KEEP=1           leave the stack running afterwards (ES_URL and KIBANA_URL are printed; the password is not)
#   ES_URL, KIBANA_URL   use an existing stack instead of starting one (ES_PASSWORD must then be its password)
#   KIBANA_WORKERS   extra background-task Kibana nodes (default 2; about 1 GB of memory each)
#   Also passed through: ES_PORT, KIBANA_PORT, SEEVAL_PROJECT, TM_CAPACITY, MIN_FREE_MB, ES_DATA_DIR,
#   KIBANA_HOME_DIR, STACK_WAIT_SECONDS (see stack.sh)
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
. "$here/pins.env"

if [ -z "${ES_PASSWORD:-}" ]; then
  ES_PASSWORD="$(head -c 24 /dev/urandom | base64 | tr -d '/+=')"
fi
export ES_PASSWORD

# Two extra background-task Kibana nodes by default: the manual runs (about 360,000 rule executions) take about
# three times longer on one node.
export KIBANA_WORKERS="${KIBANA_WORKERS:-2}"
export ELASTIC_PKG_DIR="${ELASTIC_PKG_DIR:-$HOME/.cache/simple-events/elastic-packages}"
mkdir -p "$ELASTIC_PKG_DIR"
for p in "$AWS_PKG" "$OKTA_PKG" "$GCP_PKG" "$GITHUB_PKG" "$GOOGLE_WORKSPACE_PKG" "$RULES_PKG"; do
  [ -f "$ELASTIC_PKG_DIR/$p.zip" ] || curl -fsSL -o "$ELASTIC_PKG_DIR/$p.zip" "$EPR_URL/epr/${p%-*}/$p.zip"
done

started=0
if [ -z "${ES_URL:-}" ] || [ -z "${KIBANA_URL:-}" ]; then
  export ES_PORT="${ES_PORT:-19200}" KIBANA_PORT="${KIBANA_PORT:-15601}"
  started=1
  cleanup() {
    if [ "${KEEP:-0}" = 1 ]; then
      echo "run-elastic.sh: stack left running (KEEP=1): ES_URL=$ES_URL KIBANA_URL=$KIBANA_URL; remove it with: ES_PASSWORD=... $here/stack.sh down" >&2
    else
      "$here/stack.sh" down || true
    fi
  }
  trap cleanup EXIT
  "$here/stack.sh" up
  export ES_URL="http://127.0.0.1:$ES_PORT" KIBANA_URL="http://127.0.0.1:$KIBANA_PORT"
fi

export WORK="${WORK:-$(mktemp -d)}"
export OUT_DIR="${OUT_DIR:-$WORK/results}"
ENGINES=elastic HEADLINE=elastic "$root/eval/siem/run.sh"
echo "run-elastic.sh: results in $OUT_DIR, engine files in $WORK/runs/elastic (stack started here: $started)" >&2
