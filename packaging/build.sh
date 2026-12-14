#!/bin/bash
# Build feeds from an already verified stable release payload.
set -euo pipefail
export LC_ALL=C
umask 022

fail() { printf 'KeenProxy packages: %s\n' "$*" >&2; exit 1; }
[[ $# = 3 && $1 =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] ||
    fail 'usage: packaging/build.sh vX.Y.Z RELEASE_DIR OUTPUT_DIR'
tag=$1
release=$(cd -- "$2" && pwd -P)
output=$3
source_dir=$(cd -- "$(dirname -- "$0")" && pwd -P)
repo_url=https://github.com/ordo-systems/keen-proxy
upstream_version=${tag#v}
ipk_version=$upstream_version-1
apk_version=$upstream_version-r1
openwrt_dependencies=(coreutils-stat kmod-ipt-nat-extra kmod-nft-nat)

[[ ! -e $output && ! -L $output ]] || fail 'output directory must not exist'
output=$(realpath -m -- "$output")
[[ -d ${output%/*} ]] || fail 'output parent directory must exist'
for utility in awk fakeroot gzip openssl sha256sum tar usign apk; do
    command -v "$utility" >/dev/null || fail "missing tool: $utility"
done
[[ $(apk --version) = 'apk-tools 3.0.5,'* ]] || fail 'requires apk-tools 3.0.5'
: "${KEENPROXY_USIGN_SECRET_KEY:?set to usign secret key path}"
: "${KEENPROXY_USIGN_PUBLIC_KEY:?set to usign public key path}"
: "${KEENPROXY_APK_PRIVATE_KEY:?set to RSA private key path}"

check_asset() {
    local asset=$1
    [[ -s $release/$asset && ! -L $release/$asset ]] || fail "missing release asset: $asset"
    (cd -- "$release" &&
        awk -v asset="$asset" '$2 == asset {print; count++} END {exit count != 1}' SHA256SUMS |
        sha256sum --check --strict --status) || fail "release checksum mismatch or missing checksum: $asset"
}

map=$source_dir/architectures.txt
[[ -f $release/SHA256SUMS && ! -L $release/SHA256SUMS ]] || fail 'missing SHA256SUMS'
for asset in S99keenproxy keenproxy.openwrt keenproxy-notices.tar.gz; do check_asset "$asset"; done
for arch in $(awk 'NF && $1 !~ /^#/ {print $1}' "$map" | sort -u); do
    check_asset "keenproxy-linux-$arch"
    check_asset "keenproxy-lite-linux-$arch"
done

work=$(mktemp -d -- "${output%/*}/.keenproxy-packages.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
feed=$work/result/feed
keys=$work/result/keys
mkdir -p -- "$feed" "$keys"
usign -F -p "$KEENPROXY_USIGN_PUBLIC_KEY" >/dev/null
install -m 644 -- "$KEENPROXY_USIGN_PUBLIC_KEY" "$keys/keenproxy.pub"
openssl rsa -in "$KEENPROXY_APK_PRIVATE_KEY" -passin pass: -pubout -out "$keys/keenproxy.pem"

make_hook() {
    local destination=$1 action=$2
    {
        printf '#!/bin/sh\npackage=%s\nplatform=%s\nhook=%s\n' "$pkg" "$platform" "$action"
        cat "$source_dir/lifecycle.sh"
    } > "$destination"
    chmod 755 "$destination"
}

payload() {
    local binary=$1 controller=$2 record=$3 owner=$4 notices=$5
    install -D -m 755 -- "$release/$asset" "$binary"
    install -D -m 755 -- "$release/$controller_asset" "$controller"
    install -D -m 644 -- "$release/keenproxy-notices.tar.gz" "$notices"
    printf 'current %s\nprevious \nvariant %s\n' "$tag" "$variant" > "$record"
    printf '%s\n' "$pkg" > "$owner"
}

checksum() {
    local result
    result=$(sha256sum -- "$1")
    printf '%s' "${result%% *}"
}

archive() {
    tar --format=gnu --owner=0 --group=0 --numeric-owner --sort=name \
        --mtime=@0 -C "$1" -cf - "${@:2}" | gzip -n
}

build_ipk() {
    local payload_dir=$work/data control=$work/control ipk=$work/ipk binary controller share file depends
    mkdir -- "$payload_dir" "$control" "$ipk"
    if [[ $platform = entware ]]; then
        binary=$payload_dir/opt/bin/keenproxy
        controller=$payload_dir/opt/etc/init.d/S99keenproxy
        share=$payload_dir/opt/share/keenproxy
    else
        binary=$payload_dir/usr/bin/keenproxy
        controller=$payload_dir/etc/init.d/keenproxy
        share=$payload_dir/usr/share/keenproxy
    fi
    payload "$binary" "$controller" "$share/release" "$share/package-owner" "$share/keenproxy-notices.tar.gz"
    archive "$payload_dir" . > "$ipk/data.tar.gz"
    cat > "$control/control" <<EOF
Package: $pkg
Version: $ipk_version
Architecture: $arch
Conflicts: $other
Maintainer: Ordo Systems
Section: net
Priority: optional
License: GPL-3.0-only
Source: $repo_url/tree/$tag
Installed-Size: $(du -sb -- "$payload_dir" | cut -f 1)
Description: Selective traffic routing for routers ($variant)
EOF
    if [[ $platform = openwrt ]]; then
        # opkg otherwise selects legacy on a clean system with both providers.
        printf -v depends ', %s' "${openwrt_dependencies[@]}" 'iptables-nft | iptables' 'ip6tables-nft | ip6tables'
        printf 'Depends: %s\n' "${depends:2}" >> "$control/control"
    fi
    make_hook "$control/preinst" ipk-preinst
    make_hook "$control/postinst" ipk-postinst
    make_hook "$control/prerm" ipk-prerm
    archive "$control" . > "$ipk/control.tar.gz"
    printf '2.0\n' > "$ipk/debian-binary"
    file=${pkg}_${ipk_version}_${arch}.ipk
    archive "$ipk" ./debian-binary ./control.tar.gz ./data.tar.gz > "$feed/$file"
    {
        cat "$control/control"
        printf 'Filename: %s\nSize: %s\nSHA256sum: %s\n\n' \
            "$file" "$(stat -c %s -- "$feed/$file")" "$(checksum "$feed/$file")"
    } >> "$work/Packages"
    rm -rf -- "$payload_dir" "$control" "$ipk"
}

build_apk() {
    local payload_dir=$work/data scripts=$work/scripts stage
    mkdir -- "$payload_dir" "$scripts"
    stage=$payload_dir/usr/share/keenproxy-package/$pkg
    local binary=$stage/usr/bin/keenproxy controller=$stage/etc/init.d/keenproxy share=$stage/usr/share/keenproxy
    install -d "$share"
    payload "$binary" "$controller" "$share/release" "$share/package-owner" "$stage/keenproxy-notices.tar.gz"
    printf 'binary_sha256 %s\ncontroller_sha256 %s\n' \
        "$(checksum "$binary")" "$(checksum "$controller")" >> "$share/release"
    make_hook "$scripts/activate" apk-activate
    make_hook "$scripts/remove" apk-remove
    fakeroot apk mkpkg --sign-key "$KEENPROXY_APK_PRIVATE_KEY" \
        --info "name:$pkg" --info "version:$apk_version" --info "arch:$arch" \
        --info "depends:${openwrt_dependencies[*]} iptables ip6tables !$other" --info 'license:GPL-3.0-only' \
        --info "url:$repo_url" --info 'maintainer:Ordo Systems' \
        --info "description:Selective traffic routing for routers ($variant)" \
        --script "post-install:$scripts/activate" --script "post-upgrade:$scripts/activate" \
        --script "pre-deinstall:$scripts/remove" \
        --files "$payload_dir" --output "$feed/$pkg-$apk_version-$arch.apk"
    rm -rf -- "$payload_dir" "$scripts"
}

while read -r suffix arch platforms extra; do
    [[ -n $suffix && $suffix != \#* ]] || continue
    [[ -z $extra ]] || fail "invalid architecture map row: $suffix $arch $platforms $extra"
    case "$platforms" in
        entware) platform=entware; controller_asset=S99keenproxy ;;
        openwrt|openwrt24|openwrt25) platform=openwrt; controller_asset=keenproxy.openwrt ;;
        *) fail "invalid architecture map platform: $platforms" ;;
    esac
    for variant in full lite; do
        if [[ $variant = full ]]; then pkg=keenproxy; other=keenproxy-lite; else pkg=keenproxy-lite; other=keenproxy; fi
        asset=$pkg-linux-$suffix
        if [[ $platforms != openwrt25 ]]; then build_ipk; fi
        if [[ $platforms = openwrt || $platforms = openwrt25 ]]; then build_apk; fi
    done
    if [[ $platforms = openwrt || $platforms = openwrt25 ]]; then
        apk --keys-dir "$keys" mkndx --sign-key "$KEENPROXY_APK_PRIVATE_KEY" \
            --pkgname-spec '${name}-${version}-${arch}.apk' --output "$feed/packages-$arch.adb" \
            "$feed/keenproxy-$apk_version-$arch.apk" "$feed/keenproxy-lite-$apk_version-$arch.apk"
    fi
done < "$map"

gzip -n < "$work/Packages" > "$feed/Packages.gz"
usign -S -s "$KEENPROXY_USIGN_SECRET_KEY" -m "$work/Packages" -x "$feed/Packages.sig"
usign -V -p "$keys/keenproxy.pub" -m "$work/Packages" -x "$feed/Packages.sig"
openssl dgst -sha256 -sign "$KEENPROXY_APK_PRIVATE_KEY" -passin pass: \
    -out "$feed/Packages.rsa" "$work/Packages"
mv -nT -- "$work/result" "$output"
[[ ! -d $work/result ]] || fail 'output directory already exists'
