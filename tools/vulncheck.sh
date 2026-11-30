#!/usr/bin/env bash
# Scan a KeenProxy source tree for known vulnerabilities in what its release
# binaries ship: Go modules and the standard library of the pinned toolchain
# reachable from cmd/keenproxy (govulncheck, symbol-level, linux/amd64 with
# cgo disabled like the router builds) and the production frontend packages
# embedded in the panel (npm audit). Exits non-zero when any reachable finding
# remains. The scanned tree is only read; older release tags are scanned with
# this script and their own Makefile build tags.
set -euo pipefail

GOVULNCHECK_VERSION=v1.10.0
src=$(cd "${1:-.}" && pwd)

# Release binaries are built with the compiler pinned by go.mod.
toolchain="go$(awk '$1 == "go" { print $2 }' "$src/go.mod")"
read -r full_tags lite_tags < <(printf 'vulncheck-print-tags:\n\t@echo $(TAGS) $(LITE_TAGS)\n' |
    make -s -C "$src" --no-print-directory -f Makefile -f - vulncheck-print-tags)
[[ -n "$full_tags" && -n "$lite_tags" ]] || { echo "cannot read build tags from $src/Makefile" >&2; exit 2; }
# The ui tag embeds web/dist, which a source scan does not need.
lite_tags=${lite_tags//,ui/}

# Build the scanner for the host; GOOS/GOARCH/CGO_ENABLED select only the scanned target.
bin=$(mktemp -d)
trap 'rm -rf "$bin"' EXIT
(cd "$src" && env GOTOOLCHAIN="$toolchain" GOBIN="$bin" \
    go install "golang.org/x/vuln/cmd/govulncheck@$GOVULNCHECK_VERSION")

govulncheck() {
    (cd "$src" && env GOTOOLCHAIN="$toolchain" GOOS=linux GOARCH=amd64 CGO_ENABLED=0 \
        "$bin/govulncheck" "$@")
}

status=0
echo "govulncheck $GOVULNCHECK_VERSION with $toolchain, full tags: $full_tags"
# Root at the shipped daemon; test tooling and library exports are not shipped.
govulncheck -tags "$full_tags" ./cmd/keenproxy || status=1
echo "govulncheck $GOVULNCHECK_VERSION with $toolchain, lite tags: $lite_tags"
govulncheck -tags "$lite_tags" ./cmd/keenproxy || status=1
# Only production dependencies are embedded in the shipped panel.
echo 'npm audit of production frontend dependencies'
npm audit --prefix "$src/web" --omit=dev --audit-level=low || status=1
exit "$status"
