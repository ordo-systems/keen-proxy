#!/bin/sh
# Stage released ARM64 baselines and a current test build for the Docker router.
# KP_ENTWARE_ARCH=amd64 instead stages the current build against the real x64
# Entware feed and runs only the native ECH regression: the released update
# assets and the AdGuard fixture exist for ARM64 only.
set -eu

tags=$1
shift

arch=${KP_ENTWARE_ARCH:-arm64}
case "$arch" in
arm64)
    platform=linux/arm64
    feed=https://bin.entware.net/aarch64-k3.10
    goarch=arm64
    image=keenproxy-adguard-test-arm64
    ;;
amd64)
    platform=linux/amd64
    feed=https://bin.entware.net/x64-k3.2
    goarch=amd64
    image=amd64/debian:bookworm-slim
    ;;
*)
    echo "KP_ENTWARE_ARCH must be arm64 or amd64, got '$arch'" >&2
    exit 2
    ;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
# Release downloads retry transient failures; checksum checks run once.
. test/entware/download.sh
fetch_release() {
    tag=$1
    manifest_sha=$2
    shift 2
    release="$work/releases/$tag"
    mkdir -p "$release"
    base="https://github.com/ordo-systems/keen-proxy/releases/download/$tag"
    download "$base/SHA256SUMS" "$release/SHA256SUMS"
    (cd "$release" && printf '%s  SHA256SUMS\n' "$manifest_sha" | shasum -a 256 -c -)
    for asset in keenproxy-linux-arm64 S99keenproxy install.sh "$@"; do
        download "$base/$asset" "$release/$asset"
        (cd "$release" && awk -v asset="$asset" '$2 == asset' SHA256SUMS | shasum -a 256 -c -)
    done
}

fetch_bootstrap() {
    tag=$1
    manifest_sha=$2
    release="$work/releases/$tag"
    mkdir -p "$release"
    base="https://github.com/ordo-systems/keen-proxy/releases/download/$tag"
    download "$base/SHA256SUMS" "$release/SHA256SUMS"
    (cd "$release" && printf '%s  SHA256SUMS\n' "$manifest_sha" | shasum -a 256 -c -)
    download "$base/bootstrap.sh" "$release/bootstrap.sh"
    (cd "$release" && awk '$2 == "bootstrap.sh"' SHA256SUMS | shasum -a 256 -c -)
}

if [ "$arch" = arm64 ]; then
    # Pin the SHA256SUMS digests published by the GitHub release asset API.
    fetch_release v0.9.2 272fb8393c1b2c332bbf8ba719ac81d338bb79a8679666dafa39c2ac3d733506
    fetch_release v0.14.4 762699fe294bce0cf301964b7caf6c4f1fd6de775f380e3eba8f217e076f7f59 bootstrap.sh
    # The v1.1.1 bootstrap is the old panel updater's embedded installer.
    fetch_bootstrap v1.1.1 eded5a1a174d0fad8a6d866e05bde0e1fc8cdaec235447cb07544a97ab2ce1b4
fi

CGO_ENABLED=0 GOOS=linux GOARCH=$goarch "$@" build -tags "$tags" -o "$work/keenproxy" ./cmd/keenproxy
CGO_ENABLED=0 GOOS=linux GOARCH=$goarch "$@" test -c -tags "$tags" -o "$work/keenproxy-detour-test" ./internal/runtime/engine

if [ "$arch" = amd64 ]; then
    docker run --rm --init --privileged --platform "$platform" \
        -e "KP_ENTWARE_FEED=$feed" -e "KP_ENTWARE_ARCH=$arch" \
        --mount "type=bind,source=$work/keenproxy,target=/work/keenproxy,readonly" \
        --mount "type=bind,source=$work/keenproxy-detour-test,target=/work/keenproxy-detour-test,readonly" \
        --mount "type=bind,source=$PWD/test/entware/topology.sh,target=/work/topology.sh,readonly" \
        --mount "type=bind,source=$PWD/test/entware/opkg-retry.sh,target=/work/opkg-retry.sh,readonly" \
        --mount "type=bind,source=$PWD/test/entware/download.sh,target=/work/download.sh,readonly" \
        --mount "type=bind,source=$PWD/test/entware/ech.sh,target=/work/ech.sh,readonly" \
        "$image" sh /work/ech.sh
    exit
fi

CGO_ENABLED=0 GOOS=linux GOARCH=$goarch "$@" build -o "$work/udp-probe" ./test/netns/udp-probe
docker build --platform "$platform" --build-arg DEBIAN_BASE=arm64v8/debian:bookworm-slim -t "$image" \
    -f test/netns/adguard.Dockerfile test/netns
docker run --rm --init --privileged --platform "$platform" -e "KP_ENTWARE_FEED=$feed" -e "KP_ENTWARE_ARCH=$arch" \
    --mount "type=bind,source=$work/keenproxy,target=/work/keenproxy,readonly" \
    --mount "type=bind,source=$work/keenproxy-detour-test,target=/work/keenproxy-detour-test,readonly" \
    --mount "type=bind,source=$work/udp-probe,target=/work/udp-probe,readonly" \
    --mount "type=bind,source=$PWD/test/netns/udp-ports.sh,target=/work/udp-ports.sh,readonly" \
    --mount "type=bind,source=$work/releases,target=/work/releases,readonly" \
    --mount "type=bind,source=$PWD/tools,target=/work/tools,readonly" \
    --mount "type=bind,source=$PWD/test/entware/topology.sh,target=/work/topology.sh,readonly" \
    --mount "type=bind,source=$PWD/test/entware/opkg-retry.sh,target=/work/opkg-retry.sh,readonly" \
    --mount "type=bind,source=$PWD/test/entware/download.sh,target=/work/download.sh,readonly" \
    --mount "type=bind,source=$PWD/test/entware/smoke.sh,target=/work/smoke.sh,readonly" \
    "$image" sh /work/smoke.sh
