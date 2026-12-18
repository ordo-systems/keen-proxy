#!/bin/bash
# Run only inside the disposable toolchain image, against fixture packages.
set -euo pipefail
trap 'for log in ./*.log; do [ ! -f "$log" ] || { printf "\n%s\n" "$log"; cat "$log"; }; done' ERR

[[ -f /.dockerenv && $EUID = 0 && ! -e /etc/rc.common && ! -e /usr/bin/keenproxy &&
    ! -e /opt/bin/keenproxy && ! -e /etc/keenproxy && ! -e /usr/share/keenproxy &&
    ! -e /lib/apk/db && ! -e /usr/lib/opkg ]] || {
    echo 'Native package tests require a clean disposable Docker container' >&2
    exit 1
}
fixtures=$1
next=$2
oldfeed=$fixtures/feed
newfeed=$next/feed
target=/usr/bin/keenproxy
state=/usr/share/keenproxy
cfg=/etc/keenproxy/config.yaml
actions=/tmp/keenproxy-fixture-actions
running=/tmp/keenproxy-fixture-running
marker=$state/migration-in-progress
helpers=$(cd -- "$(dirname -- "$0")" && pwd)
mkdir router-tools
stock=$PWD/openwrt-fixture
prereqs=(coreutils-stat iptables ip6tables kmod-ipt-nat-extra kmod-nft-nat)
mkdir -p /etc/keenproxy /etc/apk /etc/rc.d "$state"
printf 'x86_64\n' > /etc/apk/arch
printf 'personal settings\n' > "$cfg"
printf 'private token\n' > /etc/keenproxy/token
cat > /etc/rc.common <<'EOF'
#!/bin/sh
exec sh "$@"
EOF
cat > router-tools/iptables <<'EOF'
#!/bin/sh
set -eu
actions=/tmp/keenproxy-fixture-actions
running=/tmp/keenproxy-fixture-running
barrier=/tmp/keenproxy-fixture-barrier
family=${0##*/}
if [ "$family" = ip6tables ]; then barrier=$barrier-ipv6; fi
case "$*" in
    --version) printf '%s v1.8.11 (nf_tables)\n' "$family" ;;
    '-w -t nat -S') exit 0 ;;
    '-w -t filter -C FORWARD '*)
        if [ -e "$barrier" ]; then exit 0; fi
        printf '%s: Bad rule (does a matching rule exist in that chain?).\n' "$family" >&2
        exit 1 ;;
    '-w -t filter -I FORWARD '*)
        test -e "$running"
        test ! -e /tmp/keenproxy-fixture-reject-barrier
        if [ "$family" = iptables ]; then printf 'barrier-up\n' >> "$actions"; fi
        touch "$barrier" ;;
    '-w -t filter -D FORWARD '*)
        test -e "$running"
        if [ -e /tmp/keenproxy-fixture-reject-delete ]; then
            echo 'iptables: unknown comment match' >&2
            exit 1
        fi
        if [ ! -e "$barrier" ]; then
            echo 'iptables: Bad rule (does a matching rule exist in that chain?).' >&2
            exit 1
        fi
        if [ "$family" = iptables ]; then printf 'barrier-down\n' >> "$actions"; fi
        rm "$barrier" ;;
    '-w -t filter -S FORWARD')
        echo '-P FORWARD ACCEPT'
        if [ -e "$barrier" ]; then
            echo '-A FORWARD -m comment --comment keenproxy-release-guard -j DROP'
        fi ;;
    '-w -t nat -C PREROUTING -j '*)
        test -e "$running"
        test ! -e /tmp/keenproxy-fixture-reject-routing ;;
    '-w -t mangle -C PREROUTING -j KEENPROXY_UDP')
        test -f /tmp/keenproxy-fixture-udp-jump ;;
    *) exit 2 ;;
esac
EOF
cat > router-tools/iptables-restore <<'EOF'
#!/bin/sh
case "$*" in
    --version)
        if [ -e /tmp/keenproxy-fixture-legacy-restore ]; then
            echo 'iptables-restore v1.8.11 (legacy)'
        else
            echo 'iptables-restore v1.8.11 (nf_tables)'
        fi ;;
    '--noflush --test') [ "$(cat)" = "$(printf '*nat\nCOMMIT\n')" ] ;;
    *) exit 2 ;;
esac
EOF
cp router-tools/iptables router-tools/ip6tables
sed 's/iptables-restore v/ip6tables-restore v/' router-tools/iptables-restore > router-tools/ip6tables-restore
bash "$helpers/dependencies.sh" "$stock" x86_64 router-tools
mkdir apk-keys
cp "$fixtures/keys/keenproxy.pem" "$stock/keys/openwrt.pem" apk-keys/
apk_keys=$PWD/apk-keys
mkdir -p /opt/sbin
ln -s /usr/sbin/iptables /opt/sbin/iptables
ln -s /usr/sbin/iptables-restore /opt/sbin/iptables-restore
ln -s /usr/sbin/ip6tables /opt/sbin/ip6tables
printf '#!/bin/sh\nexit 1\n' > /usr/sbin/uci
cp /usr/sbin/uci /usr/sbin/nft
chmod +x /usr/sbin/uci /usr/sbin/nft
barrier=/tmp/keenproxy-fixture-barrier
barrier6=$barrier-ipv6
nft_plan=/tmp/keenproxy-fixture-nft
nft_preflight_failure=/tmp/keenproxy-fixture-reject-nft-check
nft_readiness_failure=/tmp/keenproxy-fixture-reject-nft-verify
nft_next_failure=/tmp/keenproxy-fixture-reject-next-nft-verify
no_iptables_jumps=/tmp/keenproxy-fixture-reject-routing
guard_released() { [[ ! -e $barrier && ! -e $barrier6 ]]; }
guard_retained() {
    test -f "$barrier" || return 1
    local control
    for control in /proc/sys/net/ipv6/conf/*/forwarding; do
        if [[ -r $control && $(cat "$control") = 1 ]]; then test -f "$barrier6"; return; fi
    done
}
lock=/var/run/keenproxy/action.lock
migration_start() {
    migration_work=$(mktemp -d "$state/keenproxy-package.XXXXXX")
    mkdir -p "$lock"
    printf '%s\n' "$migration_work" > "$marker"
    printf '%s\n' "$migration_work" > "$lock/owner"
    printf '%s\n' "$1" > "$migration_work/installer.pid"
}
migration_end() {
    rm "$marker" "$lock/owner" "$migration_work/installer.pid"
    rmdir "$lock" "$migration_work"
}

apk_from() {
    local source=$1
    shift
    apk --no-cache --repositories-file /dev/null \
        --keys-dir "$apk_keys" --repository "$source/packages-x86_64.adb" \
        --repository "$stock/feed/packages-x86_64.adb" "$@"
}

# Verify the signed flat index using the native resolver, not adbdump alone.
mkdir unsigned
if apk --arch x86_64 --root "$PWD/unsigned" --initdb \
    --no-cache --repositories-file /dev/null --keys-dir "$PWD/unsigned" \
    --repository "$oldfeed/packages-x86_64.adb" add keenproxy > unsigned.log 2>&1; then
    echo 'APK accepted an index without its trusted key' >&2
    exit 1
fi
grep -Ei 'untrusted signature' unsigned.log
apk_from "$oldfeed" add --initdb
if apk --no-cache --repositories-file /dev/null --keys-dir "$apk_keys" \
    --repository "$oldfeed/packages-x86_64.adb" add --simulate keenproxy > apk-unresolved.log 2>&1; then
    echo 'APK resolved KeenProxy without the stock prerequisite repository' >&2
    exit 1
fi
grep -F 'coreutils-stat (no such package)' apk-unresolved.log
apk_from "$oldfeed" add --simulate keenproxy > apk-plan.log
grep -F 'Installing iptables-nft ' apk-plan.log
grep -F 'Installing ip6tables-nft ' apk-plan.log
[[ ! -e $target && ! -e /usr/sbin/iptables && ! -e /usr/sbin/ip6tables ]]
apk_from "$oldfeed" add iptables-zz-legacy ip6tables-zz-legacy
apk_from "$oldfeed" add --simulate keenproxy > apk-legacy-plan.log
grep -F 'Installing keenproxy ' apk-legacy-plan.log
if grep -E 'Installing ip6?tables-nft ' apk-legacy-plan.log; then exit 1; fi
apk_from "$oldfeed" del iptables-zz-legacy ip6tables-zz-legacy
apk_from "$oldfeed" add keenproxy
test -f "$running"
for dependency in coreutils-stat iptables-nft ip6tables-nft kmod-ipt-nat-extra kmod-nft-nat; do
    apk info -e "$dependency"
done
apk_from "$oldfeed" del keenproxy
rm "$actions"
apk_from "$oldfeed" add "${prereqs[@]}"

printf 'unmanaged binary\n' > "$target"
if apk_from "$oldfeed" --initdb add keenproxy > apk-foreign.log 2>&1; then
    echo 'APK reported successful activation over an unmanaged binary' >&2
    exit 1
fi
grep -F 'refusing to replace unmanaged file' apk-foreign.log
grep -F 'APK may still list the new version as installed' apk-foreign.log
grep -Fx 'unmanaged binary' "$target"
test ! -e "$state/package-owner"
test ! -e "$actions"
apk_from "$oldfeed" info -e keenproxy
apk_from "$oldfeed" del keenproxy
grep -Fx 'unmanaged binary' "$target"
rm "$target"

# A symlink cannot impersonate the root-owned migration marker.
ln -s /dev/null "$marker"
if apk_from "$oldfeed" add keenproxy > apk-marker.log 2>&1; then
    echo 'APK accepted a symlink migration marker' >&2
    exit 1
fi
grep -F 'unsafe or stale installer migration marker' apk-marker.log
test ! -e "$target"
rm "$marker"
apk_from "$oldfeed" del keenproxy

# A protected marker with an unrelated, live PID is still stale, even if the
# flag survives the native package manager invocation.
sleep 60 &
unrelated=$!
migration_start "$unrelated"
if KEENPROXY_PACKAGE_MIGRATION=1 apk_from "$oldfeed" --preserve-env add keenproxy > apk-stale.log 2>&1; then
    echo 'APK accepted a marker owned by an unrelated process' >&2
    exit 1
fi
grep -F 'unsafe or stale installer migration marker' apk-stale.log
[[ ! -e $target && ! -e $actions ]]
kill "$unrelated"
wait "$unrelated" 2>/dev/null || :
migration_end
apk_from "$oldfeed" del keenproxy

mv /usr/sbin/iptables-restore /usr/sbin/iptables-restore.fixture
if apk_from "$oldfeed" add keenproxy > apk-missing-tools.log 2>&1; then
    echo 'APK activated without iptables-restore' >&2
    exit 1
fi
grep -F 'install compatible openwrt iptables and iptables-restore' apk-missing-tools.log
[[ ! -e $target && ! -e $state/package-owner && ! -e $actions ]]
mv /usr/sbin/iptables-restore.fixture /usr/sbin/iptables-restore
apk_from "$oldfeed" del keenproxy

# Both tools exist but must belong to the same backend.
touch /tmp/keenproxy-fixture-legacy-restore
if apk_from "$oldfeed" add keenproxy > apk-mixed-tools.log 2>&1; then
    echo 'APK activated with mixed firewall backends' >&2
    exit 1
fi
grep -F 'iptables and iptables-restore use different or unknown backends' apk-mixed-tools.log
[[ ! -e $target && ! -e $state/package-owner && ! -e $actions ]]
rm /tmp/keenproxy-fixture-legacy-restore
apk_from "$oldfeed" del keenproxy

# Test migration install AND rollback removal without the environment flag.
migration_start "$$"
ln -s ../init.d/keenproxy /etc/rc.d/S99keenproxy
mv "$cfg" "$cfg.saved"
apk_from "$oldfeed" add keenproxy
grep -Fx '# fixture: keenproxy amd64' "$target"
grep -Fx keenproxy "$state/package-owner"
[[ ! -e $actions && ! -e $cfg ]]
apk_from "$oldfeed" del keenproxy
[[ ! -e $target && ! -e $state/package-owner && ! -e $actions && ! -e $cfg && -f $marker ]]
test -L /etc/rc.d/S99keenproxy
migration_end
rm /etc/rc.d/S99keenproxy
mv "$cfg.saved" "$cfg"

apk_from "$oldfeed" add keenproxy
test -f "$running"
grep -Fx enable "$actions"
test -L /etc/rc.d/S99keenproxy
cp "$target" apk-active.before
if apk_from "$oldfeed" add keenproxy-lite > apk-conflict.log 2>&1; then
    echo 'APK accepted both variants' >&2
    exit 1
fi
grep -F 'breaks:' apk-conflict.log

# New staging succeeds, but startup fails. The old payload and active
# service survive, even though the package database can list the newer APK.
touch /tmp/keenproxy-fixture-reject-start
: > "$actions"
if apk_from "$newfeed" upgrade keenproxy > apk-upgrade.log 2>&1; then
    echo 'APK reported successful activation despite startup failure' >&2
    exit 1
fi
grep -F 'could not start the new service' apk-upgrade.log
cmp "$target" apk-active.before
grep -Fx 'current v1.2.3' "$state/release"
test -f "$running"
printf 'running\nbarrier-up\nstop\nstart\nstop\nstart\nbarrier-down\n' > apk-upgrade.actions
cmp "$actions" apk-upgrade.actions
test ! -e "$barrier"
rm /tmp/keenproxy-fixture-reject-start

# Failed TPROXY readiness must roll back to the old REDIRECT binary and
# release the barrier without requiring a mangle table for the old plan.
touch /tmp/keenproxy-fixture-next-tproxy
if apk_from "$newfeed" fix keenproxy > apk-udp.log 2>&1; then
    echo 'APK activated TPROXY without its UDP jump' >&2
    exit 1
fi
grep -F 'new service did not restore interception' apk-udp.log
grep -Fx 'current v1.2.3' "$state/release"
[[ ! -e $barrier && -f $running ]]
touch /tmp/keenproxy-fixture-udp-jump
apk_from "$newfeed" fix keenproxy
grep -Fx 'current v1.2.4' "$state/release"
[[ ! -e $barrier && -f $running ]]
rm /tmp/keenproxy-fixture-next-tproxy /tmp/keenproxy-fixture-udp-jump
apk_from "$newfeed" del keenproxy
[[ ! -e $target && ! -e $running ]]
grep -Fx disable "$actions"
[[ ! -L /etc/rc.d/S99keenproxy ]]
grep -Fx 'personal settings' "$cfg"
grep -Fx 'private token' /etc/keenproxy/token
echo 'Native APK signed repository, conflict, takeover rejection, autostart, migration and guarded upgrade/recovery passed'

# procd can report a start while native interception is missing. Simulate
# stale iptables jumps to ensure they cannot make a native start succeed.
touch "$nft_plan" "$nft_readiness_failure"
: > "$actions"
if apk_from "$oldfeed" add keenproxy > apk-nft-fresh.log 2>&1; then
    echo 'APK accepted a fresh native start without active interception' >&2
    exit 1
fi
grep -F 'new service did not restore interception' apk-nft-fresh.log
[[ ! -e $target && ! -e $running && ! -L /etc/rc.d/S99keenproxy ]]
printf 'start\nstop\n' | cmp - "$actions"
apk_from "$oldfeed" del keenproxy
rm "$nft_readiness_failure"
touch "$no_iptables_jumps"
apk_from "$oldfeed" add keenproxy

touch "$nft_preflight_failure"
: > "$actions"
if apk_from "$newfeed" upgrade keenproxy > apk-nft-preflight.log 2>&1; then
    echo 'APK activated a native candidate that failed preflight' >&2
    exit 1
fi
grep -F 'nftables preflight failed' apk-nft-preflight.log
if grep -Eq '^stop$|^barrier-up$' "$actions"; then exit 1; fi
grep -Fx 'current v1.2.3' "$state/release"
grep -Fx old "$running"
guard_released
rm "$nft_preflight_failure"

touch "$nft_next_failure"
if apk_from "$newfeed" fix keenproxy > apk-nft-rollback.log 2>&1; then
    echo 'APK accepted a native upgrade without verified candidate routing' >&2
    exit 1
fi
grep -F 'new service did not restore interception' apk-nft-rollback.log
grep -Fx 'current v1.2.3' "$state/release"
grep -Fx old "$running"
guard_released

rm "$no_iptables_jumps"
touch "$nft_readiness_failure"
if apk_from "$newfeed" fix keenproxy > apk-nft-rollback-failed.log 2>&1; then
    echo 'APK accepted missing native routing' >&2
    exit 1
fi
grep -F 'A forwarding guard may remain active' apk-nft-rollback-failed.log
grep -Fx 'current v1.2.3' "$state/release"
guard_retained
rm "$nft_next_failure" "$nft_readiness_failure"
# Simulate manual guard recovery after the previous backend is ready again.
"$target" -verify-nft -config "$cfg"
rm -f "$barrier" "$barrier6"
touch "$no_iptables_jumps"
apk_from "$newfeed" fix keenproxy
grep -Fx 'current v1.2.4' "$state/release"
grep -Fx next "$running"
guard_released
apk_from "$newfeed" del keenproxy
rm "$nft_plan" "$no_iptables_jumps"
echo 'Native APK preflight, first start, upgrade and rollback verified nftables'
apk_from "$oldfeed" del "${prereqs[@]}"

# The target opkg reads its actual signed lists through OpenWrt's key-helper
# calling convention. Pin architecture separately for each platform.
mkdir -p /etc/opkg/keys /usr/lib/opkg/lists /opt/bin /opt/etc/keenproxy
install -m 644 "$fixtures/keys/keenproxy.pub" \
    "/etc/opkg/keys/$(usign -F -p "$fixtures/keys/keenproxy.pub")"
install -m 755 "$helpers/opkg-key.sh" /usr/sbin/opkg-key
opkg_from() {
    local url=$1 arch=$2
    shift 2
    cat > opkg-fixture.conf <<EOF
dest root /
lists_dir ext /usr/lib/opkg/lists
arch all 1
arch $arch 10
option check_signature
src/gz fixtures file://$url
EOF
    if [[ $arch = x86_64 && ${opkg_stock:-1} = 1 ]]; then
        printf 'src/gz openwrt_fixture file://%s/feed\n' "$stock" >> opkg-fixture.conf
    fi
    opkg -f opkg-fixture.conf "$@"
}

mv /etc/opkg/keys/* opkg-fixture.pub
opkg_from "$oldfeed" x86_64 update > opkg-unsigned.log 2>&1 || :
grep -Fi 'signature check failed' opkg-unsigned.log
[[ ! -e /usr/lib/opkg/lists/fixtures && ! -e /usr/lib/opkg/lists/fixtures.sig ]]
if opkg_from "$oldfeed" x86_64 install keenproxy > ipk-untrusted.log 2>&1; then
    echo 'opkg accepted an index without its trusted key' >&2
    exit 1
fi
grep -F 'Unknown package' ipk-untrusted.log
mv opkg-fixture.pub "/etc/opkg/keys/$(usign -F -p "$fixtures/keys/keenproxy.pub")"
install -m 644 "$stock/keys/openwrt.pub" \
    "/etc/opkg/keys/$(usign -F -p "$stock/keys/openwrt.pub")"
opkg_stock=0 opkg_from "$oldfeed" x86_64 update
if opkg_stock=0 opkg_from "$oldfeed" x86_64 --noaction install keenproxy > ipk-unresolved.log 2>&1; then
    echo 'opkg resolved KeenProxy without the stock prerequisite repository' >&2
    exit 1
fi
grep -F 'cannot find dependency coreutils-stat' ipk-unresolved.log
opkg_from "$oldfeed" x86_64 update
opkg_from "$oldfeed" x86_64 --noaction install keenproxy > ipk-plan.log
grep -F 'Installing iptables-nft ' ipk-plan.log
grep -F 'Installing ip6tables-nft ' ipk-plan.log
[[ ! -e $target && ! -e /usr/sbin/iptables && ! -e /usr/sbin/ip6tables ]]
opkg_from "$oldfeed" x86_64 install keenproxy
test -f "$running"
for dependency in coreutils-stat iptables-nft ip6tables-nft kmod-ipt-nat-extra kmod-nft-nat; do
    opkg_from "$oldfeed" x86_64 list-installed "$dependency" | grep -F "$dependency - "
done
opkg_from "$oldfeed" x86_64 remove keenproxy
opkg_from "$oldfeed" x86_64 remove iptables-nft ip6tables-nft
opkg_from "$oldfeed" x86_64 install iptables-zz-legacy ip6tables-zz-legacy
opkg_from "$oldfeed" x86_64 --noaction install keenproxy > ipk-legacy-plan.log
grep -F 'Installing keenproxy ' ipk-legacy-plan.log
if grep -E 'Installing ip6?tables-nft ' ipk-legacy-plan.log; then exit 1; fi
opkg_from "$oldfeed" x86_64 install keenproxy
test -f "$running"
/usr/sbin/iptables --version | grep -F '(legacy)'
/usr/sbin/ip6tables --version | grep -F '(legacy)'
opkg_from "$oldfeed" x86_64 remove keenproxy
opkg_from "$oldfeed" x86_64 remove iptables-zz-legacy ip6tables-zz-legacy
opkg_from "$oldfeed" x86_64 install iptables-nft ip6tables-nft
mv "$state" "$state.real"
ln -s "$state.real" "$state"
if opkg_from "$oldfeed" x86_64 install keenproxy > ipk-state.log 2>&1; then
    echo 'opkg accepted a symlinked state directory on a fresh install' >&2
    exit 1
fi
grep -F 'unsafe package state directory' ipk-state.log
[[ ! -e $target && ! -e $running ]]
rm "$state"
mv "$state.real" "$state"
printf 'unmanaged binary\n' > "$target"
if opkg_from "$oldfeed" x86_64 install keenproxy > ipk-foreign.log 2>&1; then
    echo 'opkg accepted takeover of an unmanaged binary' >&2
    exit 1
fi
grep -F 'Aborting installation' ipk-foreign.log
grep -Fx 'unmanaged binary' "$target"
rm "$target" "$actions"
if KEENPROXY_PACKAGE_MIGRATION=1 opkg_from "$oldfeed" x86_64 install keenproxy > ipk-env-only.log 2>&1; then
    echo 'opkg accepted migration authorization from the environment alone' >&2
    exit 1
fi
grep -F 'unsafe or stale installer migration marker' ipk-env-only.log
[[ ! -e $target && ! -e $actions ]]
mv /usr/sbin/iptables /usr/sbin/iptables.fixture
if opkg_from "$oldfeed" x86_64 install keenproxy > ipk-missing-tools.log 2>&1; then
    echo 'opkg configured KeenProxy despite a missing iptables prerequisite' >&2
    exit 1
fi
grep -F 'install compatible openwrt iptables and iptables-restore' ipk-missing-tools.log
[[ -f $target && -f $state/package-owner && ! -e $actions && ! -e $running ]]
mv /usr/sbin/iptables.fixture /usr/sbin/iptables
opkg_from "$oldfeed" x86_64 configure keenproxy
test -f "$running"
opkg_from "$oldfeed" x86_64 remove keenproxy
rm "$actions"

migration_start "$$"
ln -s ../init.d/keenproxy /etc/rc.d/S99keenproxy
mv "$cfg" "$cfg.saved"
opkg_from "$oldfeed" x86_64 install keenproxy
grep -Fx '# fixture: keenproxy amd64' "$target"
[[ ! -e $actions && ! -e $cfg ]]
opkg_from "$oldfeed" x86_64 remove keenproxy
[[ ! -e $target && ! -e $actions && ! -e $cfg && -f $marker ]]
test -L /etc/rc.d/S99keenproxy
migration_end
rm /etc/rc.d/S99keenproxy
mv "$cfg.saved" "$cfg"

opkg_from "$oldfeed" x86_64 install keenproxy
opkg_from "$newfeed" x86_64 update
: > "$actions"
mv /usr/sbin/iptables /usr/sbin/iptables.fixture
if opkg_from "$newfeed" x86_64 upgrade keenproxy > ipk-upgrade-tools.log 2>&1; then
    echo 'opkg accepted a running upgrade without its firewall tools' >&2
    exit 1
fi
grep -F 'install compatible openwrt iptables and iptables-restore' ipk-upgrade-tools.log
grep -Fx 'current v1.2.3' "$state/release"
[[ -f $running && ! -e $barrier && ! -s $actions ]]
mv /usr/sbin/iptables.fixture /usr/sbin/iptables
touch /tmp/keenproxy-fixture-reject-barrier
if opkg_from "$newfeed" x86_64 upgrade keenproxy > ipk-guard.log 2>&1; then
    echo 'opkg accepted a running upgrade without a forwarding barrier' >&2
    exit 1
fi
grep -F 'Aborting installation' ipk-guard.log
grep -Fx 'current v1.2.3' "$state/release"
printf 'running\n' > ipk-guard.actions
cmp "$actions" ipk-guard.actions
rm /tmp/keenproxy-fixture-reject-barrier

: > "$actions"
touch /tmp/keenproxy-fixture-reject-start
if opkg_from "$newfeed" x86_64 upgrade keenproxy > ipk-upgrade.log 2>&1; then
    echo 'opkg reported a successful upgrade despite startup failure' >&2
    exit 1
fi
grep -F 'could not restart the service' ipk-upgrade.log
[[ -f $barrier && ! -e $running ]]
printf 'running\nbarrier-up\nstop\nstart\n' > ipk-upgrade.actions
cmp "$actions" ipk-upgrade.actions
rm /tmp/keenproxy-fixture-reject-start
touch /tmp/keenproxy-fixture-reject-routing
if opkg_from "$newfeed" x86_64 configure keenproxy > ipk-routing.log 2>&1; then
    echo 'opkg succeeded despite missing active interception' >&2
    exit 1
fi
grep -F 'interception did not recover' ipk-routing.log
[[ -f $barrier && -f $running ]]
rm /tmp/keenproxy-fixture-reject-routing
touch /tmp/keenproxy-fixture-tproxy
if opkg_from "$newfeed" x86_64 configure keenproxy > ipk-udp.log 2>&1; then
    echo 'opkg released forwarding without the required UDP jump' >&2
    exit 1
fi
grep -F 'interception did not recover' ipk-udp.log
[[ -f $barrier && -f $running ]]
touch /tmp/keenproxy-fixture-udp-jump /tmp/keenproxy-fixture-reject-delete
if opkg_from "$newfeed" x86_64 configure keenproxy > ipk-delete.log 2>&1; then
    echo 'opkg reported success after failed guard deletion with hidden comment' >&2
    exit 1
fi
grep -F 'iptables: unknown comment match' ipk-delete.log
[[ -f $barrier && -f $running ]]
rm /tmp/keenproxy-fixture-reject-delete "$barrier"
# With an actual missing-rule diagnostic AND an empty listing, recovery works.
opkg_from "$newfeed" x86_64 configure keenproxy
[[ ! -e $barrier && -f $running ]]
grep -Fx 'current v1.2.4' "$state/release"
opkg_from "$newfeed" x86_64 remove keenproxy
rm /tmp/keenproxy-fixture-tproxy /tmp/keenproxy-fixture-udp-jump

opkg_from "$oldfeed" x86_64 update
touch "$nft_plan" "$nft_readiness_failure"
: > "$actions"
if opkg_from "$oldfeed" x86_64 install keenproxy > ipk-nft-fresh.log 2>&1; then
    echo 'opkg accepted a fresh native start without active interception' >&2
    exit 1
fi
grep -F 'native nftables interception is not active' ipk-nft-fresh.log
[[ -f $target && ! -e $running && ! -L /etc/rc.d/S99keenproxy ]]
printf 'start\nstop\n' | cmp - "$actions"
rm "$nft_readiness_failure"
touch "$no_iptables_jumps"
opkg_from "$oldfeed" x86_64 configure keenproxy
grep -Fx old "$running"
opkg_from "$newfeed" x86_64 update

touch "$nft_preflight_failure"
if opkg_from "$newfeed" x86_64 upgrade keenproxy > ipk-nft-preflight.log 2>&1; then
    echo 'opkg started a native candidate that failed preflight' >&2
    exit 1
fi
grep -F 'nftables preflight failed' ipk-nft-preflight.log
test ! -e "$running"
guard_retained
rm "$nft_preflight_failure" "$no_iptables_jumps"

touch "$nft_readiness_failure"
if opkg_from "$newfeed" x86_64 configure keenproxy > ipk-nft-upgrade.log 2>&1; then
    echo 'opkg released forwarding based on stale iptables jumps' >&2
    exit 1
fi
grep -F 'interception did not recover' ipk-nft-upgrade.log
guard_retained
rm "$nft_readiness_failure"
touch "$no_iptables_jumps"
opkg_from "$newfeed" x86_64 configure keenproxy
grep -Fx 'current v1.2.4' "$state/release"
grep -Fx next "$running"
guard_released
opkg_from "$newfeed" x86_64 remove keenproxy
rm "$nft_plan" "$no_iptables_jumps"
echo 'Native IPK first start and guarded configure verified nftables'

printf 'entware settings\n' > /opt/etc/keenproxy/config.yaml
opkg_from "$oldfeed" aarch64-3.10 update

# Model the router's BusyBox stat: no -c support and 14 terse fields after the
# pathname. Keep the actual file's ownership and mode in the fixture output.
mkdir entware-bin
cat > entware-bin/stat <<'EOF'
#!/bin/sh
case "$1" in
    -t)
        if [ -e /tmp/keenproxy-fixture-bad-stat ]; then
            printf '%s 4096 8 41cz 0 0 802 260442 2 0 0 0 1797256692 1797256692 4096\n' "$2"
        else
            exec /usr/bin/stat -c '%n %s %b %f %u %g %D %i %h %t %T %X %Y %Z %o' "$2"
        fi ;;
    *) exit 1 ;;
esac
EOF
chmod +x entware-bin/stat
old_path=$PATH
export PATH="$PWD/entware-bin:$PATH"
share=/opt/share/keenproxy
mkdir -p "$share"
: > "$actions"
reject_entware_install() {
    if opkg_from "$oldfeed" aarch64-3.10 install keenproxy-lite > entware-rejected.log 2>&1; then
        echo "Entware installation accepted $1" >&2
        exit 1
    fi
    grep -F 'unsafe package state directory' entware-rejected.log
    [[ ! -e /opt/bin/keenproxy && ! -s $actions ]]
    printf 'Entware install rejected %s\n' "$1"
}
chmod 770 "$share"
reject_entware_install 'group-writable state'
chmod 702 "$share"
reject_entware_install 'world-writable state'
chmod 700 "$share"
chown 1000 "$share"
reject_entware_install 'non-root state'
chown 0 "$share"
touch /tmp/keenproxy-fixture-bad-stat
reject_entware_install 'malformed metadata'
rm /tmp/keenproxy-fixture-bad-stat
mv "$share" "$share.real"
ln -s "$share.real" "$share"
reject_entware_install 'symlinked state'
rm "$share"
mv "$share.real" "$share"

# Keep the marker contents and live installer ancestry valid while changing
# only the regular file's permissions under the terse stat fallback.
(
    umask 077
    state=$share
    marker=$share/migration-in-progress
    migration_start "$$"
    for mode in 0660 0602; do
        chmod "$mode" "$marker"
        if opkg_from "$oldfeed" aarch64-3.10 install keenproxy-lite > entware-marker.log 2>&1; then
            echo "Entware migration accepted marker mode $mode" >&2
            exit 1
        fi
        grep -F 'unsafe or stale installer migration marker' entware-marker.log
        [[ ! -e /opt/bin/keenproxy && ! -s $actions ]]
        printf 'Entware migration rejected marker mode %s\n' "$mode"
    done
    chmod 0600 "$marker"
    opkg_from "$oldfeed" aarch64-3.10 install keenproxy-lite
    grep -Fx keenproxy-lite "$share/package-owner"
    [[ -x /opt/bin/keenproxy && ! -e $running && ! -s $actions ]]
    opkg_from "$oldfeed" aarch64-3.10 remove keenproxy-lite
    [[ ! -e /opt/bin/keenproxy && ! -e $running && ! -s $actions ]]
    migration_end
    echo 'Entware migration accepted marker mode 0600 without service actions'
)

opkg_from "$oldfeed" aarch64-3.10 install keenproxy-lite
grep -Fx '# fixture: keenproxy-lite arm64' /opt/bin/keenproxy
grep -Fx keenproxy-lite /opt/share/keenproxy/package-owner
test -f "$running"
if opkg_from "$oldfeed" aarch64-3.10 install keenproxy > ipk-conflict.log 2>&1; then
    echo 'opkg accepted both variants' >&2
    exit 1
fi
grep -Ei 'conflict' ipk-conflict.log
opkg_from "$newfeed" aarch64-3.10 update

cat > /opt/sbin/xtables-multi <<'EOF'
#!/bin/sh
case "${0##*/}:$*" in
    'iptables:--version')
        if [ -e /tmp/keenproxy-fixture-nft-tables ]; then
            echo 'iptables v1.8.11 (nf_tables)'
        else
            echo 'iptables v1.4.21'
        fi ;;
    'iptables-restore:--version')
        case "$(cat /tmp/keenproxy-fixture-restore-version 2>/dev/null)" in
            mismatch) echo 'iptables-restore v1.8.11 (nf_tables)' ;;
            unrelated) echo "$0: could not initialize table (legacy)" >&2 ;;
            version-error) echo 'iptables-restore v1.4.21: could not initialize table (legacy)' >&2 ;;
            empty) exit 0 ;;
            crash) echo "$0: unrecognized option '--version'" >&2; exit 139 ;;
            basename) echo "iptables-restore: unrecognized option '--version'" >&2; exit 1 ;;
            *) echo "$0: unrecognized option '--version'" >&2 ;;
        esac ;;
    'iptables-restore:--noflush --test')
        test ! -e /tmp/keenproxy-fixture-reject-restore-test || exit 1
        exec /usr/sbin/iptables-restore "$@" ;;
    iptables:*) exec /usr/sbin/iptables "$@" ;;
    *) exit 2 ;;
esac
EOF
chmod +x /opt/sbin/xtables-multi
ln -sfn xtables-multi /opt/sbin/iptables
ln -sfn xtables-multi /opt/sbin/iptables-restore
next_ipk=$newfeed/keenproxy-lite_1.2.4-1_aarch64-3.10.ipk
: > "$actions"
reject_entware_upgrade() {
    if opkg_from "$newfeed" aarch64-3.10 install "$next_ipk" > entware-upgrade-rejected.log 2>&1; then
        echo "Entware upgrade accepted $1" >&2
        exit 1
    fi
    grep -F "$2" entware-upgrade-rejected.log
    grep -Fx 'current v1.2.3' "$share/release"
    [[ -f $running && ! -e $barrier && ! -s $actions ]]
    printf 'Entware upgrade rejected %s\n' "$1"
}
printf 'mismatch\n' > /tmp/keenproxy-fixture-restore-version
reject_entware_upgrade 'conflicting backend reports from the same target' 'different or unknown backends'
for version_case in unrelated version-error empty crash; do
    printf '%s\n' "$version_case" > /tmp/keenproxy-fixture-restore-version
    reject_entware_upgrade "restore version result: $version_case" 'could not identify the iptables-restore backend'
done
rm /tmp/keenproxy-fixture-restore-version
mkdir /opt/sbin/other
cp /opt/sbin/xtables-multi /opt/sbin/other/xtables-multi
ln -sfn other/xtables-multi /opt/sbin/iptables-restore
reject_entware_upgrade 'different canonical targets missing a restore version' 'could not identify the iptables-restore backend'
ln -sfn xtables-multi /opt/sbin/iptables-restore
touch /tmp/keenproxy-fixture-nft-tables
reject_entware_upgrade 'nftables without a restore version' 'could not identify the iptables-restore backend'
rm /tmp/keenproxy-fixture-nft-tables
touch /tmp/keenproxy-fixture-reject-restore-test
reject_entware_upgrade 'a failing restore test' 'iptables NAT or iptables-restore test failed'
rm /tmp/keenproxy-fixture-reject-restore-test

opkg_from "$newfeed" aarch64-3.10 install "$next_ipk"
printf 'check\nbarrier-up\nstop\nstart\nbarrier-down\n' > entware-upgrade.actions
cmp "$actions" entware-upgrade.actions
: > "$actions"
opkg_from "$newfeed" aarch64-3.10 install "$next_ipk"
[[ ! -s $actions ]]
opkg_from "$newfeed" aarch64-3.10 remove keenproxy-lite
[[ ! -e /opt/bin/keenproxy && ! -e $running ]]
grep -Fx 'entware settings' /opt/etc/keenproxy/config.yaml
printf 'basename\n' > /tmp/keenproxy-fixture-restore-version
opkg_from "$newfeed" aarch64-3.10 install keenproxy-lite
test -f "$running"
opkg_from "$newfeed" aarch64-3.10 remove keenproxy-lite
rm /tmp/keenproxy-fixture-restore-version
export PATH="$old_path"
echo 'Native opkg signed repository, architecture selection, conflict, preinst veto, guarded upgrade and migration passed'
