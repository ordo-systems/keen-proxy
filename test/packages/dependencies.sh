#!/bin/bash
# Build a separate, signed stand-in for the OpenWrt prerequisite repositories.
set -euo pipefail

output=$1 arch=$2 tools=$3
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$output/feed" "$output/keys"
feed=$output/feed
keys=$output/keys
usign -G -s "$work/usign.key" -p "$keys/openwrt.pub"
openssl genrsa -out "$work/apk.key" 2048
openssl rsa -in "$work/apk.key" -pubout -out "$keys/openwrt.pem"

archive() {
    tar --owner=0 --group=0 -C "$1" -czf - "${@:2}"
}

for pkg in coreutils-stat ip6tables-nft ip6tables-zz-legacy iptables-nft iptables-zz-legacy \
    kmod-ipt-nat-extra kmod-nft-nat; do
    data=$work/data control=$work/control ipk=$work/ipk
    mkdir "$data" "$control" "$ipk"
    provides= ipk_version=6.6.119-r1 apk_version=6.12.71-r1
    case "$pkg" in
        iptables-*|ip6tables-*)
            provides=${pkg%%-*}
            ipk_version=1.8.10-r1 apk_version=1.8.10-r2
            mkdir -p "$data/usr/sbin"
            for name in "$provides" "$provides-restore"; do
                if [[ $pkg = *-nft ]]; then
                    install -m 755 "$tools/$name" "$data/usr/sbin/$name"
                else
                    sed 's/(nf_tables)/(legacy)/g' "$tools/$name" > "$data/usr/sbin/$name"
                    chmod 755 "$data/usr/sbin/$name"
                fi
            done ;;
        coreutils-stat)
            ipk_version=9.7-r1 apk_version=9.9-r2
            mkdir -p "$data/usr/libexec"
            ln -s /usr/bin/stat "$data/usr/libexec/stat-coreutils" ;;
    esac
    # Kernel and coreutils behavior belongs to the container, not these packages.
    mkdir -p "$data/usr/share/openwrt-fixture"
    printf '%s\n' "$pkg" > "$data/usr/share/openwrt-fixture/$pkg"
    info=()
    if [[ -n $provides ]]; then
        apk_provides=$provides=$apk_version
        [[ $pkg != *-zz-legacy ]] || apk_provides+=" $provides-legacy=$apk_version"
        info=(--info "provides:$apk_provides")
    fi
    fakeroot apk mkpkg --sign-key "$work/apk.key" \
        --info "name:$pkg" --info "arch:$arch" --info "version:$apk_version" "${info[@]}" \
        --files "$data" --output "$feed/$pkg-$apk_version-$arch.apk"
    cat > "$control/control" <<EOF
Package: $pkg
Version: $ipk_version
Architecture: $arch
Description: OpenWrt prerequisite fixture
EOF
    if [[ -n $provides ]]; then
        ipk_provides=$provides priority=300
        if [[ $pkg = *-zz-legacy ]]; then ipk_provides+=", $provides-legacy"; priority=200; fi
        names=/usr/libexec/openwrt-fixture/$pkg
        mkdir -p "$data$names"
        for name in "$provides" "$provides-restore"; do
            mv "$data/usr/sbin/$name" "$data$names/$name"
        done
        printf 'Provides: %s\nAlternatives: %s:/usr/sbin/%s:%s/%s, %s:/usr/sbin/%s-restore:%s/%s-restore\n' \
            "$ipk_provides" "$priority" "$provides" "$names" "$provides" \
            "$priority" "$provides" "$names" "$provides" >> "$control/control"
    fi
    archive "$data" . > "$ipk/data.tar.gz"
    archive "$control" . > "$ipk/control.tar.gz"
    printf '2.0\n' > "$ipk/debian-binary"
    file=${pkg}_${ipk_version}_${arch}.ipk
    archive "$ipk" ./debian-binary ./control.tar.gz ./data.tar.gz > "$feed/$file"
    checksum=$(sha256sum "$feed/$file")
    {
        cat "$control/control"
        printf 'Filename: %s\nSize: %s\nSHA256sum: %s\n\n' \
            "$file" "$(stat -c %s "$feed/$file")" "${checksum%% *}"
    } >> "$work/Packages"
    rm -rf "$data" "$control" "$ipk"
done
gzip -n < "$work/Packages" > "$feed/Packages.gz"
usign -S -s "$work/usign.key" -m "$work/Packages" -x "$feed/Packages.sig"
apk --keys-dir "$keys" mkndx --sign-key "$work/apk.key" \
    --pkgname-spec '${name}-${version}-${arch}.apk' --output "$feed/packages-$arch.adb" "$feed/"*.apk
