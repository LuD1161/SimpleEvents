#!/bin/sh
# Per-package coverage floor. Every package with Go statements must reach the floor (default 80%) by its own
# tests; the total gate (90%) alone lets a well-tested package hide an untested one.
#
#   scripts/coverage-floor.sh               run `go test -count=1 -cover ./...` and check its output
#   scripts/coverage-floor.sh FILE          check saved `go test -cover` output (CI reuses the gate step's run)
#   COVERAGE_FLOOR=85 scripts/coverage-floor.sh   use another floor
#
# Packages without statements print no percentage and are skipped. Folders whose names start with an underscore
# (sources/_template) are skipped too: ./... does not list them, and CI tests the template separately.
set -eu

floor="${COVERAGE_FLOOR:-80}"

if [ $# -gt 0 ]; then
	input="$1"
else
	input=$(mktemp)
	trap 'rm -f "$input"' EXIT
	if ! go test -count=1 -cover ./... >"$input" 2>&1; then
		cat "$input"
		echo "coverage-floor: tests failed; fix them before checking coverage" >&2
		exit 1
	fi
fi

awk -F'\t' -v floor="$floor" '
/coverage: [0-9.]+% of statements/ {
	pkg = $2
	if (pkg ~ /\/_/) next
	match($0, /coverage: [0-9.]+%/)
	pct = substr($0, RSTART + 10, RLENGTH - 11)
	n++
	if (pct + 0 < floor + 0) bad[++nb] = sprintf("  %5.1f%%  %s", pct, pkg)
}
END {
	if (n == 0) { print "coverage-floor: no per-package coverage lines in the input"; exit 1 }
	if (nb > 0) {
		printf "coverage-floor: %d of %d packages are below the %s%% per-package floor:\n", nb, n, floor
		for (i = 1; i <= nb; i++) print bad[i]
		exit 1
	}
	printf "coverage-floor: all %d packages are at or above %s%%\n", n, floor
}' "$input"
