#!/usr/bin/env bash
# Start or stop the local Elasticsearch and Kibana (docker-compose.yml) that the Elastic engine runs against.
#
#   ES_PASSWORD=... eval/siem/elastic/stack.sh up      start both and wait until Kibana is ready
#   ES_PASSWORD=... eval/siem/elastic/stack.sh down    remove the containers and their data volume
#
# ES_PASSWORD is the password of the `elastic` superuser. It is read from the environment only and is never
# printed or written to a file. The `kibana_system` password and Kibana's saved-object encryption key are derived
# from it (sha256 with a fixed prefix), so they are stable across restarts and also never stored.
# Optional: ES_PORT (default 19200), KIBANA_PORT (default 15601), SEEVAL_PROJECT (compose project and container
# name prefix, default seeval-elastic), MIN_FREE_MB (default 4500 plus 1000 per worker; `up` refuses to start with less memory available,
# because a Splunk container may be running next to it), STACK_WAIT_SECONDS (default 1800, per service),
# ES_DATA_DIR (a host directory for the Elasticsearch data instead of a docker volume; `down` empties it),
# KIBANA_HOME_DIR (an extracted official Kibana tarball of the pinned version; see docker-compose.kibana-files.yml).
# The last two only matter on a host whose docker storage disk is slow. KIBANA_WORKERS (default 0): extra
# background-task Kibana nodes, about 1 GB of memory each, to finish the manual runs sooner.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
. "$here/pins.env"
export ELASTICSEARCH_VERSION
export RULES_PKG_VERSION="${RULES_PKG##*-}"
: "${ES_PASSWORD:?set ES_PASSWORD (the elastic superuser password to create)}"
export ES_PASSWORD
export ES_PORT="${ES_PORT:-19200}" KIBANA_PORT="${KIBANA_PORT:-15601}" SEEVAL_PROJECT="${SEEVAL_PROJECT:-seeval-elastic}"
derive() { printf '%s:%s' "$1" "$ES_PASSWORD" | sha256sum | cut -c1-"$2"; }
KIBANA_SYSTEM_PASSWORD="$(derive seeval-kibana-system 32)"
KIBANA_ENCRYPTION_KEY="$(derive seeval-kibana-eso 64)"
export KIBANA_SYSTEM_PASSWORD KIBANA_ENCRYPTION_KEY
compose_files=(-f "$here/docker-compose.yml")
if [ -n "${KIBANA_HOME_DIR:-}" ]; then
  v="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$KIBANA_HOME_DIR/package.json")"
  [ "$v" = "$ELASTICSEARCH_VERSION" ] || { echo "stack.sh: KIBANA_HOME_DIR holds Kibana $v, pinned $ELASTICSEARCH_VERSION" >&2; exit 4; }
  export KIBANA_HOME_DIR
  compose_files+=(-f "$here/docker-compose.kibana-files.yml")
fi
dc() { docker compose "${compose_files[@]}" "$@"; }
# Credentials go to curl on stdin, never on the command line.
curl_es() { printf 'user = "elastic:%s"\n' "$ES_PASSWORD" | curl -s -m 30 -K - "$@"; }

case "${1:-}" in
  up)
    avail_mb="$(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo)"
    need_mb="${MIN_FREE_MB:-$(( 4500 + 1000 * ${KIBANA_WORKERS:-0} ))}"
    if [ "$avail_mb" -lt "$need_mb" ]; then
      echo "stack.sh: only ${avail_mb} MB of memory available; Elasticsearch and Kibana need about 4 GB plus 1 GB per worker (need ${need_mb} MB; MIN_FREE_MB overrides)" >&2
      exit 3
    fi
    if [ -n "${ES_DATA_DIR:-}" ]; then
      # Elasticsearch runs as uid 1000 in the container and must be able to write here.
      mkdir -p "$ES_DATA_DIR" && chmod 0777 "$ES_DATA_DIR"
    fi
    dc up -d elasticsearch >&2
    deadline=$(( $(date +%s) + ${STACK_WAIT_SECONDS:-1800} ))
    until [ "$(curl_es -o /dev/null -w '%{http_code}' "http://127.0.0.1:$ES_PORT/_cluster/health?wait_for_status=yellow&timeout=1s")" = 200 ]; do
      [ "$(date +%s)" -lt "$deadline" ] || { echo "stack.sh: Elasticsearch did not start; see: docker logs $SEEVAL_PROJECT-es" >&2; exit 1; }
      sleep 3
    done
    # Kibana connects as the built-in kibana_system user, which needs a password set once.
    # (curl reads its credentials on stdin, so the body comes through a separate pipe.)
    curl_es -o /dev/null -f -X POST "http://127.0.0.1:$ES_PORT/_security/user/kibana_system/_password" \
      -H 'Content-Type: application/json' --data-binary @/dev/fd/3 \
      3< <(printf '{"password":"%s"}' "$KIBANA_SYSTEM_PASSWORD")
    dc up -d kibana >&2
    if [ "${KIBANA_WORKERS:-0}" -gt 0 ]; then
      dc --profile workers up -d --scale kibana-worker="$KIBANA_WORKERS" kibana-worker >&2
    fi
    deadline=$(( $(date +%s) + ${STACK_WAIT_SECONDS:-1800} ))
    while [ "$(date +%s)" -lt "$deadline" ]; do
      lvl="$( (curl_es "http://127.0.0.1:$KIBANA_PORT/api/status" || true) | python3 -I -c 'import json,sys
try: print(json.load(sys.stdin)["status"]["overall"]["level"])
except Exception: print("")' || true)"
      if [ "$lvl" = available ]; then
        # Workers publish no port; wait until each one logs that it is available, so that no manual run is
        # picked up by a node that has not loaded its licence yet (such an execution fails).
        ready=1
        for c in $(docker ps -q --filter "label=com.docker.compose.project=$SEEVAL_PROJECT" --filter "label=com.docker.compose.service=kibana-worker"); do
          docker logs "$c" 2>&1 | grep -q "Kibana is now available" || ready=0
        done
        [ "$ready" = 1 ] && { echo "stack.sh: Elasticsearch on 127.0.0.1:$ES_PORT, Kibana on 127.0.0.1:$KIBANA_PORT (${KIBANA_WORKERS:-0} workers)" >&2; exit 0; }
      fi
      sleep 3
    done
    echo "stack.sh: Kibana did not become available; see: docker logs $SEEVAL_PROJECT-kibana" >&2
    exit 1
    ;;
  down)
    dc --profile workers down -v >&2
    if [ -n "${ES_DATA_DIR:-}" ] && [ -d "$ES_DATA_DIR" ]; then
      # Files there belong to the container's user; remove them from inside a container.
      docker run --rm -v "$ES_DATA_DIR:/d" --entrypoint sh "docker.elastic.co/elasticsearch/elasticsearch:$ELASTICSEARCH_VERSION" \
        -c 'rm -rf /d/* /d/.[!.]*' >&2 || true
    fi
    ;;
  *)
    echo "usage: stack.sh up|down" >&2
    exit 2
    ;;
esac
