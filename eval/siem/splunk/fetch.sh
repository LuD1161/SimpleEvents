#!/usr/bin/env bash
# Downloads the public, pinned packages of the Splunk engine into a directory and checks their sha256: the ESCU app
# from GitHub releases of splunk/security_content, and the public CIM app from splunk/addonfactory-splunk_sa_cim.
# Never called by run.sh or engine.sh: the harness makes no network requests at run time unless you run this yourself.
#
#   eval/siem/splunk/fetch.sh DEST          (needs curl)
#
# It prints the ESCU_DIR to export. The Splunkbase add-ons cannot be fetched without a login; fetch.sh lists them.
# The Splunk image itself is pulled by Docker at the tag pinned in pins.env the first time engine.sh starts it.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
. "$here/pins.env"
dest="${1:?usage: fetch.sh DEST}"
mkdir -p "$dest"
dest="$(cd "$dest" && pwd)"
sha() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
get() {  # url file sha256
  local url="$1" file="$dest/$2" want="$3"
  if [ ! -f "$file" ] || [ "$(sha "$file")" != "$want" ]; then
    curl -fsSL --retry 3 -o "$file.part" "$url"
    mv "$file.part" "$file"
  fi
  local got
  got="$(sha "$file")"
  if [ "$got" != "$want" ]; then
    echo "fetch.sh: $2 has sha256 $got, pinned $want" >&2
    exit 1
  fi
  echo "fetch.sh: $2 ok" >&2
}
get "$ESCU_URL" "$ESCU_FILE" "$ESCU_SHA256"
get "$CIM_PUBLIC_URL" "$CIM_PUBLIC_FILE" "$CIM_PUBLIC_SHA256"
echo "fetch.sh: for mode addons, download these from Splunkbase (login needed) into SPLUNK_ADDONS_DIR:" >&2
printf '%s\n' "$SPLUNKBASE_ADDONS" | while IFS='|' read -r app id ver file _; do
  [ -n "$app" ] && echo "  $file   ($app $ver, https://splunkbase.splunk.com/app/$id)" >&2
done
echo "export ESCU_DIR=$dest"
