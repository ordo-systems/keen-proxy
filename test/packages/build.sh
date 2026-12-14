#!/bin/bash
# Build feeds using disposable files and signing keys, not router executables.
set -euo pipefail

repo=$(cd -- "$(dirname -- "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
mkdir release
for arch in amd64 386 armv5 arm64 mipsle mipsbe; do
    for pkg in keenproxy keenproxy-lite; do
        printf '#!/bin/sh\n# fixture: %s %s\n' "$pkg" "$arch" > "release/$pkg-linux-$arch"
        cat >> "release/$pkg-linux-$arch" <<'EOF'
generation=old
[ "$2" = -config ] && [ -f "$3" ] || exit 2
fixture=/tmp/keenproxy-fixture
case "$1" in
    -check-nft) [ -f "$fixture-nft" ] && [ ! -f "$fixture-reject-nft-check" ]; exit $? ;;
    -verify-nft)
        [ "$0" = /usr/bin/keenproxy ] && [ -f "$fixture-nft" ] &&
            [ "$(cat "$fixture-running")" = "$generation" ] &&
            [ ! -f "$fixture-reject-nft-verify" ] &&
            { [ "$generation" = old ] || [ ! -f "$fixture-reject-next-nft-verify" ]; }
        exit $? ;;
    -dry-run) ;;
    *) exit 2 ;;
esac
if [ -f "$fixture-nft" ]; then
    printf '# nft -f -\nadd table inet keenproxy\n'
    exit 0
fi
printf '# jumps\niptables -t nat -I PREROUTING 1 -j KEENPROXY_TCP\n'
if [ -f "$fixture-tproxy" ] || { [ "$generation" = next ] && [ -f "$fixture-next-tproxy" ]; }; then
    printf 'iptables -t mangle -I PREROUTING 1 -j KEENPROXY_UDP\n'
fi
EOF
    done
done
for controller in S99keenproxy keenproxy.openwrt; do
    cat > "release/$controller" <<'EOF'
#!/bin/sh
generation=old
action=${2:-${1:-}}
printf '%s\n' "$action" >> /tmp/keenproxy-fixture-actions
case "$action" in
    start)
        if [ "$generation" = next ] && [ -e /tmp/keenproxy-fixture-reject-start ]; then exit 1; fi
        printf '%s\n' "$generation" > /tmp/keenproxy-fixture-running ;;
    stop) rm -f /tmp/keenproxy-fixture-running ;;
    running|check) test -f /tmp/keenproxy-fixture-running ;;
    enable) ln -sf ../init.d/keenproxy /etc/rc.d/S99keenproxy ;;
    disable) rm -f /etc/rc.d/S99keenproxy ;;
esac
EOF
done
tar -czf release/keenproxy-notices.tar.gz -C "$repo" LICENSE
(cd release && sha256sum -- * > SHA256SUMS)

# Reject missing release assets and corrupt checksums before publishing a feed.
cp -r release damaged
printf 'corrupt\n' >> damaged/keenproxy-linux-amd64
usign -G -s usign.key -p usign.pub
openssl genrsa -out apk.key 2048
export KEENPROXY_USIGN_SECRET_KEY="$work/usign.key"
export KEENPROXY_USIGN_PUBLIC_KEY="$work/usign.pub"
export KEENPROXY_APK_PRIVATE_KEY="$work/apk.key"
if "$repo/packaging/build.sh" v1.2.3 damaged invalid > invalid.log 2>&1; then
    echo 'Accepted corrupt release asset' >&2
    exit 1
fi
test ! -e invalid
"$repo/packaging/build.sh" v1.2.3 release feeds

feed=feeds/feed
gzip -dc "$feed/Packages.gz" > Packages
usign -V -p feeds/keys/keenproxy.pub -m Packages -x "$feed/Packages.sig"
grep -Fxq 'Version: 1.2.3-1' Packages
grep -Fxq 'Architecture: aarch64-3.10' Packages
grep -Fxq 'Architecture: x86_64' Packages
(cd "$feed" && awk '/^Filename:/ {file=$2} /^SHA256sum:/ {print $2 "  " file}' "$work/Packages" | sha256sum -c --strict)
openssl dgst -sha256 -verify feeds/keys/keenproxy.pem \
    -signature "$feed/Packages.rsa" Packages
printf 'tamper\n' >> Packages
if usign -V -q -p feeds/keys/keenproxy.pub -m Packages -x "$feed/Packages.sig"; then
    echo 'Verified a changed IPK index' >&2
    exit 1
fi
if openssl dgst -sha256 -verify feeds/keys/keenproxy.pem -signature "$feed/Packages.rsa" Packages > /dev/null 2>&1; then
    echo 'Verified a changed Entware index' >&2
    exit 1
fi
apk --keys-dir "$work/feeds/keys" verify "$feed/"*-x86_64.apk
apk --keys-dir "$work/feeds/keys" adbdump "$feed/packages-x86_64.adb" > Packages.adb.txt
grep -F 'version: 1.2.3-r1' Packages.adb.txt
grep -F 'pkgname-spec: ${name}-${version}-${arch}.apk' Packages.adb.txt
test "$(find "$feed" -name '*.ipk' | wc -l)" -eq 64
test "$(find "$feed" -name '*.apk' | wc -l)" -eq 50
test "$(find "$feed" -name '*.adb' | wc -l)" -eq 25
echo 'Fixture feeds, signatures, and release integrity passed'

if [[ ${1:-} = --native ]]; then
    # Distinguish the running candidate and restored release in readiness probes.
    sed -i 's/^generation=old$/generation=next/' release/keenproxy.openwrt release/keenproxy-linux-amd64
    (cd release && rm SHA256SUMS && sha256sum -- * > SHA256SUMS)
    "$repo/packaging/build.sh" v1.2.4 release upgrade
    bash "$repo/test/packages/native.sh" "$work/feeds" "$work/upgrade"
fi
