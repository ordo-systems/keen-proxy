#!/bin/sh
# Stage released ARM64 baselines and a current test build for the Docker router.
set -eu

tags=$1
shift

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
fetch_release() {
    tag=$1
    shift
    release="$work/releases/$tag"
    mkdir -p "$release"
    base="https://github.com/ordo-systems/keen-proxy/releases/download/$tag"
    for asset in SHA256SUMS keenproxy-linux-arm64 S99keenproxy install.sh "$@"; do
        curl -fsSL --retry 2 --max-time 120 "$base/$asset" -o "$release/$asset"
    done
}
fetch_release v0.9.2
fetch_release v0.14.4 bootstrap.sh
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 "$@" build -tags "$tags" -o "$work/keenproxy" ./cmd/keenproxy
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 "$@" test -c -tags "$tags" -o "$work/keenproxy-detour-test" ./internal/engine

docker build --platform linux/arm64 -t keenproxy-adguard-test-arm64 \
    -f test/netns/adguard.Dockerfile test/netns
docker run --rm --init --privileged --platform linux/arm64 \
    --mount "type=bind,source=$work/keenproxy,target=/work/keenproxy,readonly" \
    --mount "type=bind,source=$work/keenproxy-detour-test,target=/work/keenproxy-detour-test,readonly" \
    --mount "type=bind,source=$work/releases,target=/work/releases,readonly" \
    --mount "type=bind,source=$PWD/tools,target=/work/tools,readonly" \
    --mount "type=bind,source=$PWD/test/entware/smoke.sh,target=/work/smoke.sh,readonly" \
    keenproxy-adguard-test-arm64 sh /work/smoke.sh
