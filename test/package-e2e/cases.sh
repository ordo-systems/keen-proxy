#!/bin/bash
# Use the container's actual package databases and run the real package hooks.
set -euo pipefail
[[ -f /.dockerenv && $EUID = 0 && ! -e /etc/openwrt_release && ! -e /etc/rc.common &&
    ! -e /usr/bin/keenproxy && ! -e /etc/keenproxy && ! -e /usr/share/keenproxy &&
    ! -e /lib/apk/db && ! -e /usr/lib/opkg ]] || {
    echo 'Package end-to-end tests require a clean disposable Docker container' >&2
    exit 1
}
work=/tmp/keenproxy-package-e2e
mkdir -m 700 "$work"
cd "$work"
trap 'rc=$?; if (( rc != 0 )); then
    for log in ./*.log; do
        [[ ! -f $log ]] || { printf "\n%s\n" "$log"; cat "$log"; }
    done >&2
fi' EXIT

tag=v1.2.4
arch=aarch64_generic
other_arch=x86_64
pkg_apk=keenproxy-1.2.4-r1-$arch.apk
index=packages-$arch.adb
url=https://github.com/ordo-systems/keen-proxy/releases
binary=/usr/bin/keenproxy
service=/etc/init.d/keenproxy
share=/usr/share/keenproxy
config=/etc/keenproxy/config.yaml
token=/etc/keenproxy/token
stock=$work/openwrt-fixture
prereqs=(coreutils-stat iptables-nft ip6tables-nft kmod-ipt-nat-extra kmod-nft-nat)

# The only fakes are router boundaries and the GitHub download transport.
# APK maintainer scripts clear environment variables, so use a fixed container path.
mkdir release
cat > controller <<'EOF'
#!/bin/sh
# KeenProxy OpenWrt service
# Recognizes KEENPROXY_SERVICE_LOCK_TOKEN in the managed service contract.
set -eu
cd /tmp/keenproxy-package-e2e
release_kind=fixture
case "$1" in
    running) test -f running ;;
    enabled) test -f enabled ;;
    start) printf '%s\n' "$release_kind" > running; printf 'start:%s\n' "$release_kind" >> actions ;;
    stop)
        if [ "$release_kind" = old ]; then
            test -f /usr/share/keenproxy/migration-in-progress
            test -d /var/run/keenproxy/action.lock
        fi
        rm running
        printf 'stop:%s\n' "$release_kind" >> actions ;;
    enable) touch enabled; printf 'enable\n' >> actions ;;
    disable) rm -f enabled; printf 'disable\n' >> actions ;;
    *) exit 2 ;;
esac
EOF
sed 's/release_kind=fixture/release_kind=package/' controller > release/keenproxy.openwrt
sed 's/KeenProxy OpenWrt service/KeenProxy Entware service/' release/keenproxy.openwrt > release/S99keenproxy
# Model a REDIRECT plan in the same format as the daemon's dry-run.
cat > redirect.rules <<'EOF'
*nat
:KEENPROXY_DNS - [0:0]
:KEENPROXY_TCP - [0:0]
-A KEENPROXY_DNS -i br-lan -p udp -m udp --dport 53 -j REDIRECT --to-ports 5354
-A KEENPROXY_DNS -i br-lan -p tcp -m tcp --dport 53 -j REDIRECT --to-ports 5354
-A KEENPROXY_TCP -p tcp -m tcp --dport 53 -j RETURN
-A KEENPROXY_TCP -i br-lan -s 192.0.2.10/32 -p tcp -j REDIRECT --to-ports 7901
COMMIT
*filter
:KEENPROXY_QUIC - [0:0]
:KEENPROXY_DNS_GUARD - [0:0]
-A KEENPROXY_QUIC -p udp --dport 443 -m conntrack --ctstate DNAT -j RETURN
-A KEENPROXY_QUIC -i br-lan -s 192.0.2.10/32 -p udp -m udp --dport 443 -j REJECT --reject-with icmp-port-unreachable
COMMIT
EOF
for cpu in amd64 386 armv5 arm64 mipsle mipsbe; do
    for package in keenproxy keenproxy-lite; do
        {
            printf '#!/bin/sh\n# fixture: %s %s %s\n' "$package" "$cpu" "$tag"
            cat <<'EOF'
set -eu
[ "$#" = 3 ] && [ "$1" = -dry-run ] && [ "$2" = -config ] || exit 2
grep -Fxq 'schema_version: 1' "$3"
cat <<'PLAN'

# iptables-restore --noflush
EOF
            cat redirect.rules
            cat <<'EOF'

# jumps
iptables -t nat -I PREROUTING 1 -j KEENPROXY_TCP
iptables -t nat -I PREROUTING 1 -j KEENPROXY_DNS
iptables -t filter -I FORWARD 1 -j KEENPROXY_QUIC
iptables -t filter -I INPUT 1 -j KEENPROXY_DNS_GUARD
iptables -t filter -I FORWARD 1 -j KEENPROXY_DNS_GUARD
PLAN
EOF
        } > "release/$package-linux-$cpu"
    done
done
tar -czf release/keenproxy-notices.tar.gz -C /src LICENSE
(cd release; sha256sum -- * > SHA256SUMS)
usign -G -s usign.key -p usign.pub
openssl genrsa -out apk.key 2048
KEENPROXY_USIGN_SECRET_KEY="$work/usign.key" KEENPROXY_USIGN_PUBLIC_KEY="$work/usign.pub" \
    KEENPROXY_APK_PRIVATE_KEY="$work/apk.key" /src/packaging/build.sh "$tag" release packages
cp packages/keys/* release/
cp packages/feed/* release/
(cd release; sha256sum keenproxy.pem keenproxy.pub *.apk *.adb *.ipk Packages.* >> SHA256SUMS)
# Pin the private installer copy to the exact disposable public key bytes.
pub_sha256=$(sha256sum release/keenproxy.pub | awk '{print $1}')
pem_sha256=$(sha256sum release/keenproxy.pem | awk '{print $1}')
sed -E \
    -e "s/^trusted_pub_sha256=.*/trusted_pub_sha256=$pub_sha256/" \
    -e "s/^trusted_pem_sha256=.*/trusted_pem_sha256=$pem_sha256/" \
    /src/tools/package-install.sh > "$work/package-install.sh"

# OpenWrt's apk build uses wget for repository downloads. Do not stub apk:
# both transports hand the original bytes to the real resolver/verifier.
cat > transport <<'EOF'
#!/bin/sh
set -eu
destination=-
while [ "$#" -gt 0 ]; do
    case "$1" in
        -o|-O) destination=$2; shift ;;
        --proto|--proto-redir|--connect-timeout|--max-time|--retry|-T) shift ;;
        -fsSL|-q) ;;
        https://github.com/ordo-systems/keen-proxy/releases/*|https://fixture.invalid/openwrt/*) url=$1 ;;
        *) echo "Unexpected transport option: $1" >&2; exit 2 ;;
    esac
    shift
done
base=https://github.com/ordo-systems/keen-proxy/releases
case "$url" in
    "$base"/download/v1.2.4/*|"$base"/latest/download/*) asset=${url##*/}; file=$PACKAGE_E2E_FEED/$asset ;;
    https://fixture.invalid/openwrt/*) asset=${url##*/}; file=/tmp/keenproxy-package-e2e/openwrt-fixture/feed/$asset ;;
    *) echo "Unexpected release URL: $url" >&2; exit 2 ;;
esac
printf '%s %s\n' "${0##*/}" "$asset" >> /tmp/keenproxy-package-e2e/transport.log
if [ "$destination" = - ]; then cat "$file"; else cp "$file" "$destination"; fi
EOF
install -m 755 transport /usr/bin/curl
install -m 755 transport /usr/bin/wget
export PACKAGE_E2E_FEED="$work/release"

# Debian merges /sbin into /usr/sbin. Simulate OpenWrt's real /sbin directory.
if [[ -L /sbin ]]; then
    rm /sbin
    mkdir /sbin
    ln -s /usr/sbin/killall5 /sbin/killall5 # Debian's real pidof resolves here.
fi
install -m 755 "$(command -v apk)" /usr/bin/apk
install -m 755 "$(command -v opkg)" /bin/opkg
printf '#!/bin/sh\nexec sh "$@"\n' > /etc/rc.common
printf '#!/bin/sh\nexit 0\n' > /sbin/procd
printf '#!/bin/sh\nexit 1\n' > /usr/sbin/uci
cp /usr/sbin/uci /usr/sbin/nft
mkdir router-tools
cat > router-tools/iptables <<'EOF'
#!/bin/sh
set -eu
cd /tmp/keenproxy-package-e2e
family=${0##*/}
barrier=barrier-$family
case "$*" in
    '--version') printf '%s v1.8.9 (nf_tables)\n' "$family" ;;
    '-t nat -S'|'-w -t nat -S') echo '-P PREROUTING ACCEPT' ;;
    '-w -t filter -C FORWARD '*)
        if [ -f "$barrier" ]; then exit 0; fi
        printf '%s: Bad rule (does a matching rule exist in that chain?).\n' "$family" >&2
        exit 1 ;;
    '-w -t filter -I FORWARD '*) test -f running; touch "$barrier"; echo "barrier-up:$family" >> actions ;;
    '-w -t filter -D FORWARD '*) test -f running; rm "$barrier"; echo "barrier-down:$family" >> actions ;;
    '-w -t filter -S FORWARD')
        echo '-P FORWARD ACCEPT'
        if [ -f "$barrier" ]; then
            echo '-A FORWARD -m comment --comment keenproxy-release-guard -j DROP'
        fi ;;
    '-w -t nat -C PREROUTING -j KEENPROXY_DNS'|'-w -t nat -C PREROUTING -j KEENPROXY_TCP')
        test -f running ;;
    '-t mangle -S'|'-w -t mangle -S') echo '-P PREROUTING ACCEPT' ;;
    *) exit 2 ;;
esac
EOF
cat > router-tools/iptables-restore <<'EOF'
#!/bin/sh
set -eu
case "$*" in
    '--version') echo 'iptables-restore v1.8.9 (nf_tables)' ;;
    '--noflush --test')
        cd /tmp/keenproxy-package-e2e
        cat > restore-probe
        cmp restore.expected restore-probe ;;
    *) exit 2 ;;
esac
EOF
cp router-tools/iptables router-tools/ip6tables
sed 's/iptables-restore v/ip6tables-restore v/' router-tools/iptables-restore > router-tools/ip6tables-restore
bash /src/test/packages/dependencies.sh "$stock" "$arch" router-tools
chmod +x /sbin/procd /usr/sbin/{uci,nft}
printf '*nat\nCOMMIT\n' > restore.expected
mkdir -p /etc/apk/keys /etc/apk/repositories.d
install -m 644 "$stock/keys/openwrt.pem" /etc/apk/keys/openwrt.pem
printf '%s\n' "$stock/feed/packages-$arch.adb" > /etc/apk/repositories.d/openwrt-fixture.list
printf '%s\n' "$arch" > /etc/apk/arch
printf "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='25.12.0'\n" > /etc/openwrt_release
apk --repositories-file /dev/null add --initdb
apk add "${prereqs[@]}"

installer() { sh -s -- --version "$tag" "$@" < "$work/package-install.sh"; }
migrate() { installer --migrate --expect-current v1.2.3 --expect-variant full; }
old_release() {
    mkdir -p "$share" /etc/keenproxy
    sed 's/release_kind=fixture/release_kind=old/' controller > old-service
    printf '#!/bin/sh\n# old bootstrap binary v1.2.3\nexit 0\n' > old-binary
    printf 'current v1.2.3\nprevious v1.2.2\nvariant full\n' > old-record
    printf 'schema_version: 1\n# retained settings\n' > old-config
    printf 'test-token\n' > old-token
    install -m 755 old-binary "$binary"
    install -m 755 old-service "$service"
    install -m 644 old-record "$share/release"
    install -m 600 old-config "$config"
    install -m 600 old-token "$token"
    printf 'old\n' > running
    touch enabled
    : > actions
}
no_transaction() {
    test ! -e barrier-iptables
    test ! -e barrier-ip6tables
    test ! -e "$share/migration-in-progress"
    test ! -e "$share/package-install-in-progress"
    test ! -e /var/lock/keenproxy-install.lock
    test ! -e /var/run/keenproxy/action.lock
}
migration_actions() {
    local ipv6=0
    if grep -qx 1 /proc/sys/net/ipv6/conf/*/forwarding 2>/dev/null; then ipv6=1; fi
    {
        printf '%s\n' barrier-up:iptables
        if (( ipv6 )); then printf '%s\n' barrier-up:ip6tables; fi
        printf '%s\n' stop:old start:package barrier-down:iptables
        if (( ipv6 )); then printf '%s\n' barrier-down:ip6tables; fi
    } | diff -u - actions
    printf 'Migration guard order and cleanup verified (IPv6 forwarding=%s)\n' "$ipv6"
}
retained() {
    cmp old-config "$config"
    cmp old-token "$token"
    test "$(stat -c '%a' "$config")" = 600
    test "$(stat -c '%a' "$token")" = 600
    test -f enabled
    no_transaction
}
active() {
    local package=$1 variant=$2
    cmp "release/$package-linux-arm64" "$binary"
    cmp release/keenproxy.openwrt "$service"
    grep -Fx "current $tag" "$share/release"
    grep -Fx "variant $variant" "$share/release"
    grep -Fx "$package" "$share/package-owner"
    grep -Fx package running
    test -f enabled
    no_transaction
}
untouched() {
    cmp old-binary "$binary"
    cmp old-service "$service"
    cmp old-record "$share/release"
    grep -Fx old running
    test ! -s actions
    test ! -e "$share/package-owner"
    retained
}
reject_migration() {
    local scenario=$1 expected=$2 status=0
    PACKAGE_E2E_FEED="$work/$scenario" migrate > "$scenario.log" 2>&1 || status=$?
    test "$status" = 1
    grep -Ei "$expected" "$scenario.log"
    untouched
    printf '%s rejected before stopping the old service (exit %s)\n' "$scenario" "$status"
}

old_release
migrate > apk-migration.log 2>&1
apk info -e 'keenproxy=1.2.4-r1'
active keenproxy full
retained
migration_actions
cmp release/keenproxy.pem /etc/apk/keys/keenproxy.pem
grep -Fx "$url/latest/download/$index" /etc/apk/repositories.d/keenproxy.list
echo 'OpenWrt 25.12 APK migration passed'

apk --repositories-file /dev/null del keenproxy
apk --repositories-file /dev/null del "${prereqs[@]}"
rm "$config" "$token" /etc/apk/repositories.d/keenproxy.list /etc/apk/keys/keenproxy.pem
# The migration above uses /usr/bin/apk; fresh install must find /sbin/apk alone.
mv /usr/local/bin/apk /sbin/apk
rm /usr/bin/apk
hash -r
test "$(command -v apk)" = /sbin/apk
rm -f restore-probe
: > actions
installer --lite > apk-fresh.log 2>&1
apk info -e 'keenproxy-lite=1.2.4-r1'
active keenproxy-lite lite
grep -Fx 'schema_version: 1' "$config"
cmp restore.expected restore-probe
printf 'start:package\nenable\n' | cmp - actions
for dependency in "${prereqs[@]}"; do apk info -e "$dependency"; done
echo 'OpenWrt 25.12 APK fresh lite install passed using only /sbin/apk'
apk --repositories-file /dev/null del keenproxy-lite
rm /etc/apk/repositories.d/keenproxy.list /etc/apk/keys/keenproxy.pem

old_release
cp -al release apk-tamper
rm "apk-tamper/$index"
openssl genrsa -out untrusted.key 2048
apk --keys-dir "$work/packages/keys" mkndx --sign-key untrusted.key \
    --pkgname-spec '${name}-${version}-${arch}.apk' --output "apk-tamper/$index" \
    "release/$pkg_apk"
reject_migration apk-tamper 'untrusted signature'
test ! -e /etc/apk/keys/keenproxy.pem
test ! -e /etc/apk/repositories.d/keenproxy.list
cp -al release apk-wrong-arch
cp --remove-destination "release/packages-$other_arch.adb" "apk-wrong-arch/$index"
reject_migration apk-wrong-arch 'cannot fetch requested signed APK|APK preflight'
test ! -e /etc/apk/keys/keenproxy.pem
test ! -e /etc/apk/repositories.d/keenproxy.list
test -z "$(apk list --installed keenproxy)"
apk --repositories-file /dev/null del "${prereqs[@]}"

printf "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='24.10.5'\n" > /etc/openwrt_release
# Replace the Debian aliases with the ordinary directories under OpenWrt's
# writable /var. The native installer intentionally rejects those aliases.
for state_dir in run lock; do
    if [[ -L /var/$state_dir ]]; then
        unlink "/var/$state_dir"
        mkdir "/var/$state_dir"
    fi
done
mkdir -p /etc/opkg/keys
install -m 644 "$stock/keys/openwrt.pub" \
    "/etc/opkg/keys/$(usign -F -p "$stock/keys/openwrt.pub")"
install -m 755 /src/test/packages/opkg-key.sh /usr/sbin/opkg-key
cat > /etc/opkg.conf <<EOF
dest root /
lists_dir ext /usr/lib/opkg/lists
arch all 1
arch $arch 10
option check_signature
src/gz openwrt_fixture https://fixture.invalid/openwrt
EOF
opkg update
opkg install "${prereqs[@]}"
cp -al release ipk-tamper
rm ipk-tamper/Packages.gz
{ gzip -dc release/Packages.gz; printf '\n'; } | gzip > ipk-tamper/Packages.gz
reject_migration ipk-tamper 'OpenWrt index signature verification failed'
migrate > ipk-migration.log 2>&1
opkg status keenproxy | grep -Fx 'Version: 1.2.4-1'
opkg status keenproxy | grep -E '^Status: .* installed$'
for dependency in "${prereqs[@]}"; do opkg list-installed "$dependency" | grep -F "$dependency - "; done
active keenproxy full
retained
migration_actions
cmp release/keenproxy.pub "/etc/opkg/keys/$(usign -F -p release/keenproxy.pub)"
grep -Fx "src/gz keenproxy $url/latest/download" /etc/opkg/keenproxy.conf
echo 'OpenWrt 24.10 opkg migration passed'
