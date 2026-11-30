#!/usr/bin/env bash
# Write an SPDX JSON SBOM for the router binaries in a dist directory and the
# frontend packages embedded in them. Go modules come from each binary's build
# information, so build tags and the toolchain are reflected exactly; frontend
# packages come from the production part of web/package-lock.json.
#
# Usage: tools/generate-sbom.sh <dist-dir> <output> <version>
# Run from the source root of the built commit. The output depends only on the
# payload and the commit, so a rebuild of the same release byte-matches it.
set -euo pipefail

SYFT_VERSION=v1.57.2
dist=$1 output=$2 version=$3

commit=$(git rev-parse HEAD)
created=$(TZ=UTC git show -s --date=format-local:%Y-%m-%dT%H:%M:%SZ --format=%cd HEAD)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
stage="$work/keenproxy"
mkdir -p "$stage/bin" "$stage/web" "$work/tools"

shopt -s nullglob
binaries=0
for path in "$dist"/keenproxy-linux-* "$dist"/keenproxy-lite-linux-*; do
    case "${path##*/}" in keenproxy-linux-test) continue ;; esac
    cp "$path" "$stage/bin/"
    binaries=$((binaries + 1))
done
(( binaries > 0 )) || { echo "no router binaries in $dist" >&2; exit 1; }
cp web/package.json web/package-lock.json "$stage/web/"

GOBIN="$work/tools" go install "github.com/anchore/syft/cmd/syft@$SYFT_VERSION"
SYFT_CHECK_FOR_APP_UPDATE=false "$work/tools/syft" scan "dir:$stage" -q \
    --source-name keenproxy --source-version "$version" \
    -o "spdx-json=$work/raw.spdx.json"

# Replace the per-run timestamp and random namespace with release identity.
jq --arg created "$created" \
    --arg namespace "https://spdx.org/spdxdocs/keenproxy-$version-$commit" '
    .creationInfo.created = $created | .documentNamespace = $namespace
' "$work/raw.spdx.json" > "$output"
