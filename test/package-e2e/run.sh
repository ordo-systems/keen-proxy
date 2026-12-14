#!/bin/sh
# Requires Docker and build-time access to the package-tool sources.
set -eu
repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
image=$(docker build --quiet -f "$repo/test/packages/Dockerfile" "$repo")
exec docker run --rm --network none \
    --mount "type=bind,source=$repo,target=/src,readonly" \
    "$image" bash /src/test/package-e2e/cases.sh
