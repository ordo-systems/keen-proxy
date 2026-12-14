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
mkdir -p /etc/keenproxy /etc/apk /etc/rc.d "$state"
printf 'x86_64\n' > /etc/apk/arch
printf 'personal settings\n' > "$cfg"
printf 'private token\n' > /etc/keenproxy/token
printf 'unmanaged binary\n' > "$target"
cat > /etc/rc.common <<'EOF'
#!/bin/sh
exec sh "$@"
EOF
cat > /usr/sbin/iptables <<'EOF'
#!/bin/sh
set -eu
actions=/tmp/keenproxy-fixture-actions
running=/tmp/keenproxy-fixture-running
barrier=/tmp/keenproxy-fixture-barrier
case "$*" in
    --version) echo 'iptables v1.8.11 (nf_tables)' ;;
    '-w -t nat -S') exit 0 ;;
    '-w -t filter -C FORWARD '*) test -e "$barrier" ;;
    '-w -t filter -I FORWARD '*)
        test -e "$running"
        test ! -e /tmp/keenproxy-fixture-reject-barrier
        printf 'barrier-up\n' >> "$actions"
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
        printf 'barrier-down\n' >> "$actions"
        rm "$barrier" ;;
    '-w -t filter -S FORWARD') echo '-P FORWARD ACCEPT' ;;
    '-w -t nat -C PREROUTING -j '*)
        test -e "$running"
        test ! -e /tmp/keenproxy-fixture-reject-routing ;;
    '-w -t mangle -C PREROUTING -j KEENPROXY_UDP')
        test -f /tmp/keenproxy-fixture-udp-jump ;;
    *) exit 2 ;;
esac
EOF
chmod +x /usr/sbin/iptables
cat > /usr/sbin/iptables-restore <<'EOF'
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
chmod +x /usr/sbin/iptables-restore
mkdir -p /opt/sbin
ln -s /usr/sbin/iptables /opt/sbin/iptables
ln -s /usr/sbin/iptables-restore /opt/sbin/iptables-restore
printf '#!/bin/sh\nexit 1\n' > /usr/sbin/uci
cp /usr/sbin/uci /usr/sbin/nft
chmod +x /usr/sbin/uci /usr/sbin/nft
barrier=/tmp/keenproxy-fixture-barrier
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
        --keys-dir "$fixtures/keys" --repository "$source/packages-x86_64.adb" "$@"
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

# The target opkg reads its actual signed lists through OpenWrt's key-helper
# calling convention. Pin architecture separately for each platform.
mkdir -p /etc/opkg/keys /usr/lib/opkg/lists /opt/bin /opt/etc/keenproxy
install -m 644 "$fixtures/keys/keenproxy.pub" \
    "/etc/opkg/keys/$(usign -F -p "$fixtures/keys/keenproxy.pub")"
cat > /usr/sbin/opkg-key <<'EOF'
#!/bin/sh
set -eu
[ "$1" = verify ]
(gzip -dc "$3" 2>/dev/null || cat "$3") | usign -V -P /etc/opkg/keys -q -x "$2" -m -
EOF
chmod +x /usr/sbin/opkg-key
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
opkg_from "$oldfeed" x86_64 update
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
    echo 'opkg unpacked over a missing iptables prerequisite' >&2
    exit 1
fi
grep -F 'install compatible openwrt iptables and iptables-restore' ipk-missing-tools.log
[[ ! -e $target && ! -e $state/package-owner && ! -e $actions ]]
mv /usr/sbin/iptables.fixture /usr/sbin/iptables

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

printf 'entware settings\n' > /opt/etc/keenproxy/config.yaml
opkg_from "$oldfeed" aarch64-3.10 update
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
: > "$actions"
opkg_from "$newfeed" aarch64-3.10 install "$newfeed/keenproxy-lite_1.2.4-1_aarch64-3.10.ipk"
printf 'check\nbarrier-up\nstop\nstart\nbarrier-down\n' > entware-upgrade.actions
cmp "$actions" entware-upgrade.actions
: > "$actions"
opkg_from "$newfeed" aarch64-3.10 install "$newfeed/keenproxy-lite_1.2.4-1_aarch64-3.10.ipk"
[[ ! -s $actions ]]
opkg_from "$newfeed" aarch64-3.10 remove keenproxy-lite
[[ ! -e /opt/bin/keenproxy && ! -e $running ]]
grep -Fx 'entware settings' /opt/etc/keenproxy/config.yaml
echo 'Native opkg signed repository, architecture selection, conflict, preinst veto, guarded upgrade and migration passed'
