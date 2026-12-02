#!/usr/bin/env bash
# Downloads the pinned inputs of the pySigma engine into a directory. Never called by run.sh or engine.sh: the
# harness makes no network requests at run time unless you run this yourself.
#
#   eval/siem/sigma-pysigma/fetch.sh DEST        (needs python3 3.10 or later with venv, git)
#
# Creates DEST/venv with sigma-cli and the official Splunk and Elasticsearch backends from requirements.txt (exact
# versions, sha256 verified by pip), clones SigmaHQ and Suzaku at the pinned commits, and prints the environment
# variables engine.sh needs.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
. "$here/pins.env"
dest="${1:?usage: fetch.sh DEST}"
mkdir -p "$dest"
dest="$(cd "$dest" && pwd)"
if [ ! -x "$dest/venv/bin/python" ]; then
  python3 -m venv "$dest/venv"
  "$dest/venv/bin/python" -m pip install --quiet --require-hashes --no-deps -r "$here/requirements.txt"
fi
clone() { # url commit dir
  if [ ! -d "$3/.git" ]; then git clone --quiet --filter=blob:none "$1" "$3"; fi
  git -C "$3" fetch --quiet origin "$2" 2>/dev/null || git -C "$3" fetch --quiet origin
  git -C "$3" -c advice.detachedHead=false checkout --quiet "$2"
}
clone "$SIGMA_REPO" "$SIGMA_COMMIT" "$dest/sigma"
clone "$SUZAKU_REPO" "$SUZAKU_COMMIT" "$dest/suzaku-rules"
cat <<OUT
Pinned inputs are in $dest. Before running eval/siem/run.sh:
export PYSIGMA_VENV="$dest/venv"
export SIGMA_DIR="$dest/sigma"
export SUZAKU_DIR="$dest/suzaku-rules"
OUT
