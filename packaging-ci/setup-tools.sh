#!/usr/bin/env bash
# Build the signing tools from the OpenWrt 25.12 source mirror and package hashes.
set -euo pipefail

bin=$1
mkdir -p "$bin"
bin=$(cd "$bin" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

apk=apk-3.0.5
usign='usign-2025.10.03~c4c72b1b'
for source in "$apk" "$usign"; do
    curl --fail --silent --show-error --location --retry 3 \
        "https://sources.openwrt.org/$source.tar.zst" -o "$source.tar.zst"
done
sha256sum --check --strict <<EOF
bdb70571302d4baeafd4558522a49ce4c834c2acb51b954a19a3eea7f20b01b7  $apk.tar.zst
889e58b295505bdde749ec260414fd24411ce2437e5049a7d5cf4e410e8cbe9d  $usign.tar.zst
EOF
for source in "$apk" "$usign"; do
    tar -xf "$source.tar.zst"
done

VERSION=3.0.5 meson setup apk-build "$apk" --wrap-mode=nodownload \
    -Ddefault_library=static -Dcrypto_backend=openssl -Durl_backend=wget \
    -Dzstd=disabled -Ddocs=disabled -Dhelp=disabled -Dlua=disabled \
    -Dpython=disabled -Dtests=disabled
meson compile -C apk-build apk:executable
install -m 0755 apk-build/src/apk "$bin/apk"
cmake -S "$usign" -B usign-build -DUSE_LIBUBOX=OFF
cmake --build usign-build
install -m 0755 usign-build/usign "$bin/usign"
