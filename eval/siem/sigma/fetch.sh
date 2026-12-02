#!/usr/bin/env bash
# Downloads the pinned inputs of the Sigma engine into a directory. Never called by run.sh or engine.sh: the harness
# makes no network requests at run time unless you run this yourself.
#
#   eval/siem/sigma/fetch.sh DEST          (needs curl, unzip, git, sha256sum or shasum)
#
# Fetches Zircolite $ZIRCOLITE_VERSION (release archive, checksum verified) and the SigmaHQ and Suzaku rule
# repositories at the pinned commits, then prints the three environment variables engine.sh needs.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
. "$here/pins.env"
dest="${1:?usage: fetch.sh DEST}"
mkdir -p "$dest"
dest="$(cd "$dest" && pwd)"

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) plat=linux-x64; want="$ZIRCOLITE_SHA256_linux_x64" ;;
  Linux-aarch64|Linux-arm64) plat=linux-arm64; want="$ZIRCOLITE_SHA256_linux_arm64" ;;
  Darwin-arm64) plat=macos-arm64; want="$ZIRCOLITE_SHA256_macos_arm64" ;;
  *) echo "fetch.sh: no pinned Zircolite build for $(uname -s)-$(uname -m)" >&2; exit 1 ;;
esac
zip="Zircolite-$ZIRCOLITE_VERSION-$plat.zip"
if [ ! -f "$dest/$zip" ]; then
  curl -fL --retry 3 -o "$dest/$zip.part" "$ZIRCOLITE_RELEASE_URL/$zip"
  mv "$dest/$zip.part" "$dest/$zip"
fi
if command -v sha256sum >/dev/null; then got="$(sha256sum "$dest/$zip" | cut -d' ' -f1)"
else got="$(shasum -a 256 "$dest/$zip" | cut -d' ' -f1)"; fi
if [ "$got" != "$want" ]; then
  echo "fetch.sh: checksum mismatch for $zip: got $got, pinned $want" >&2
  exit 1
fi
rm -rf "$dest/zircolite"
mkdir -p "$dest/zircolite"
unzip -q "$dest/$zip" -d "$dest/zircolite"
zbin="$(find "$dest/zircolite" -maxdepth 2 -type f -name Zircolite | head -n1)"

clone() { # url commit dir
  if [ ! -d "$3/.git" ]; then git clone --quiet --filter=blob:none "$1" "$3"; fi
  git -C "$3" fetch --quiet origin "$2" 2>/dev/null || git -C "$3" fetch --quiet origin
  git -C "$3" -c advice.detachedHead=false checkout --quiet "$2"
}
clone "$SIGMA_REPO" "$SIGMA_COMMIT" "$dest/sigma"
clone "$SUZAKU_REPO" "$SUZAKU_COMMIT" "$dest/suzaku-rules"

cat <<EOF
Pinned inputs are in $dest. Before running eval/siem/run.sh:
export ZIRCOLITE="$zbin"
export SIGMA_DIR="$dest/sigma"
export SUZAKU_DIR="$dest/suzaku-rules"
EOF
