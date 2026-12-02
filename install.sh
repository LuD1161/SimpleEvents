#!/bin/sh
# Install simple-events from a GitHub release.
#
#   curl -fsSL https://raw.githubusercontent.com/LuD1161/SimpleEvents/main/install.sh | sh
#
# Downloads the release archive for this OS and CPU, checks it against the release's checksums.txt, and puts
# the simple-events binary in /usr/local/bin when that folder is writable, else in ~/.local/bin. Never runs sudo.
#
# Environment:
#   SIMPLE_EVENTS_VERSION      version to install, for example 0.1.0 (default: the latest release)
#   SIMPLE_EVENTS_INSTALL_DIR  folder to put the binary in (default: see above)
#   SIMPLE_EVENTS_BASE_URL     where releases live (default: https://github.com/LuD1161/SimpleEvents/releases)
set -eu

REPO_URL="${SIMPLE_EVENTS_BASE_URL:-https://github.com/LuD1161/SimpleEvents/releases}"

say() { printf 'simple-events install: %s\n' "$*" >&2; }
die() { say "error: $*"; exit 1; }

if command -v curl >/dev/null 2>&1; then
  fetch() { curl -fsSL -o "$2" "$1"; }
  final_url() { curl -fsSLI -o /dev/null -w '%{url_effective}' "$1"; }
elif command -v wget >/dev/null 2>&1; then
  fetch() { wget -q -O "$2" "$1"; }
  final_url() { wget -q -S --spider "$1" 2>&1 | sed -n 's/^ *[Ll]ocation: *//p' | tail -n 1 | tr -d '\r'; }
else
  die "needs curl or wget"
fi

case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  *) die "unsupported OS $(uname -s); on Windows download the .zip from $REPO_URL" ;;
esac
case "$(uname -m)" in
  x86_64 | amd64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) die "unsupported CPU $(uname -m); releases are built for amd64 and arm64" ;;
esac

version="${SIMPLE_EVENTS_VERSION:-}"
if [ -z "$version" ]; then
  latest="$(final_url "$REPO_URL/latest" || true)"
  version="${latest##*/tag/v}"
  case "$version" in
    "" | */* | *latest*) die "could not find the latest release at $REPO_URL (none published yet?); set SIMPLE_EVENTS_VERSION or use: go install github.com/LuD1161/SimpleEvents/cmd/simple-events@latest" ;;
  esac
fi
version="${version#v}"

archive="simple-events_${version}_${os}_${arch}.tar.gz"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT INT TERM

say "downloading simple-events $version for $os/$arch"
fetch "$REPO_URL/download/v$version/$archive" "$tmp/$archive" || die "download failed: $REPO_URL/download/v$version/$archive"
fetch "$REPO_URL/download/v$version/checksums.txt" "$tmp/checksums.txt" || die "download failed: checksums.txt"

want="$(awk -v f="$archive" '$2 == f || $2 == "*" f { print $1 }' "$tmp/checksums.txt")"
[ -n "$want" ] || die "$archive is not listed in checksums.txt"
if command -v sha256sum >/dev/null 2>&1; then
  got="$(sha256sum "$tmp/$archive" | awk '{ print $1 }')"
elif command -v shasum >/dev/null 2>&1; then
  got="$(shasum -a 256 "$tmp/$archive" | awk '{ print $1 }')"
else
  die "needs sha256sum or shasum to check the download"
fi
[ "$got" = "$want" ] || die "checksum mismatch for $archive (got $got, want $want)"

tar -xzf "$tmp/$archive" -C "$tmp" simple-events || die "could not unpack $archive"

dir="${SIMPLE_EVENTS_INSTALL_DIR:-}"
if [ -z "$dir" ]; then
  if [ -d /usr/local/bin ] && [ -w /usr/local/bin ]; then dir=/usr/local/bin; else dir="$HOME/.local/bin"; fi
fi
mkdir -p "$dir" || die "cannot create $dir"
install -m 0755 "$tmp/simple-events" "$dir/simple-events" 2>/dev/null || {
  cp "$tmp/simple-events" "$dir/simple-events" && chmod 0755 "$dir/simple-events"
} || die "cannot write to $dir (set SIMPLE_EVENTS_INSTALL_DIR to a folder you own)"

say "installed $dir/simple-events ($("$dir/simple-events" --version 2>/dev/null || echo "$version"))"
case ":$PATH:" in
  *":$dir:"*) ;;
  *) say "add $dir to your PATH, for example: export PATH=\"$dir:\$PATH\"" ;;
esac
say "next: simple-events generate -n 20000 --seed 1 --labels truth.jsonl > events.jsonl"
