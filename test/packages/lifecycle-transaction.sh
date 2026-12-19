#!/bin/bash
# Focused package hook transaction tests in a synthetic root with fake tools.
# It needs neither root nor Docker. A temporary copy of lifecycle.sh substitutes
# only the synthetic-root runtime check and a selectable /proc root.
set -u

repo=$(cd -- "$(dirname -- "$0")/../.." && pwd -P)
lifecycle=$repo/packaging/lifecycle.sh
base=$(mktemp -d "${TMPDIR:-/tmp}/keenproxy-lifecycle.XXXXXX") || exit 1
trap 'rm -rf -- "$base"' EXIT
export TROOT="$base/root"
proc=$base/proc
fakebin=$base/bin
mkdir -p "$fakebin" "$proc"

real_stat=$(command -v stat) || exit 1
real_mv=$(command -v mv) || exit 1
real_ln=$(command -v ln) || exit 1

cat > "$fakebin/stat" <<EOF_STAT
#!/bin/sh
if [ "\$1" = -c ] && [ "\$2" = '%u %a' ]; then
    if mode=\$("$real_stat" -c '%a' "\$3" 2>/dev/null); then :
    elif mode=\$("$real_stat" -f '%Lp' "\$3" 2>/dev/null); then :
    else exit 1
    fi
    printf '0 %s\\n' "\$mode"
    exit 0
fi
if [ "\$1" = -t ]; then exit 1; fi
exec "$real_stat" "\$@"
EOF_STAT
cat > "$fakebin/mv" <<EOF_MV
#!/bin/sh
if [ "\${REJECT_UPGRADE_MOVE:-0}" = 1 ]; then
    for arg in "\$@"; do
        case "\$arg" in */.package-upgrade)
            echo 'mv: simulated failure' >&2
            exit 1 ;;
        esac
    done
fi
exec "$real_mv" "\$@"
EOF_MV
cat > "$fakebin/ln" <<EOF_LN
#!/bin/sh
if [ "\${REJECT_MARKER_LINK:-0}" = 1 ]; then
    for arg in "\$@"; do
        case "\$arg" in */package-install-in-progress)
            echo 'ln: simulated marker conflict' >&2
            exit 1 ;;
        esac
    done
fi
exec "$real_ln" "\$@"
EOF_LN
cat > "$fakebin/sleep" <<'SH'
#!/bin/sh
exit 0
SH
cat > "$fakebin/uci" <<'SH'
#!/bin/sh
case "$*" in
    '-q get firewall.@defaults[0].flow_offloading'|'-q get firewall.@defaults[0].flow_offloading_hw')
        [ -f "$TROOT/flow-offloading" ] && { echo on; exit 0; }
        exit 1 ;;
    *) exit 1 ;;
esac
SH
cat > "$fakebin/nft" <<'SH'
#!/bin/sh
case "$*" in
    'list flowtable inet fw4 ft') [ -f "$TROOT/nft-flowtable" ] && exit 0; exit 1 ;;
    *) exit 1 ;;
esac
SH
cat > "$fakebin/iptables" <<'SH'
#!/bin/sh
set -u
case "$*" in
    --version) echo 'iptables v1.8.11 (nf_tables)' ;;
    '-w -t nat -S') exit 0 ;;
    '-w -t filter -C FORWARD '*)
        if [ -f "$TROOT/guard-check-error" ]; then
            cat "$TROOT/guard-check-error" >&2
            exit 1
        fi
        if [ -f "$TROOT/reject-guard-check" ]; then echo 'iptables: rule check failed' >&2; exit 2; fi
        if [ -f "$TROOT/guard4" ]; then exit 0; fi
        echo 'iptables: Bad rule (does a matching rule exist in that chain?).' >&2
        exit 1 ;;
    '-w -t filter -I FORWARD '*)
        printf 'iptables-I\n' >> "$TROOT/guard-actions"
        if [ -f "$TROOT/reject-barrier" ]; then
            [ ! -f "$TROOT/partial-barrier4" ] || touch "$TROOT/guard4"
            echo 'iptables: cannot insert' >&2
            exit 1
        fi
        touch "$TROOT/guard4"
        if [ -f "$TROOT/signal-parent-after-insert4" ]; then
            kill -TERM "$PPID" 2>/dev/null || exit 1
        fi ;;
    '-w -t filter -D FORWARD '*)
        if [ -f "$TROOT/reject-delete" ]; then echo 'iptables: unknown comment match' >&2; exit 1; fi
        if [ ! -f "$TROOT/guard4" ]; then echo 'iptables: Bad rule (does a matching rule exist in that chain?).' >&2; exit 1; fi
        rm -f "$TROOT/guard4" ;;
    '-w -t filter -S FORWARD')
        if [ -f "$TROOT/reject-guard-list" ]; then echo 'iptables: list failed' >&2; exit 2; fi
        if [ -f "$TROOT/guard4" ]; then echo '-A FORWARD -m comment --comment keenproxy-release-guard -j DROP'; else echo '-P FORWARD ACCEPT'; fi ;;
    '-w -t nat -C PREROUTING -j '*) test -f "$TROOT/routing" && [ ! -f "$TROOT/reject-routing" ] ;;
    '-w -t mangle -C PREROUTING -j KEENPROXY_UDP') test -f "$TROOT/udp-jump" ;;
    *) exit 2 ;;
esac
SH
cat > "$fakebin/ip6tables" <<'SH'
#!/bin/sh
set -u
case "$*" in
    --version) echo 'ip6tables v1.8.11 (nf_tables)' ;;
    '-w -t filter -C FORWARD '*)
        if [ -f "$TROOT/guard-check-error" ]; then
            cat "$TROOT/guard-check-error" >&2
            exit 1
        fi
        if [ -f "$TROOT/reject-guard-check" ]; then echo 'ip6tables: rule check failed' >&2; exit 2; fi
        if [ -f "$TROOT/guard6" ]; then exit 0; fi
        echo 'ip6tables: Bad rule (does a matching rule exist in that chain?).' >&2
        exit 1 ;;
    '-w -t filter -I FORWARD '*)
        printf 'ip6tables-I\n' >> "$TROOT/guard-actions"
        if [ -f "$TROOT/reject-ipv6-barrier" ]; then
            [ ! -f "$TROOT/partial-barrier6" ] || touch "$TROOT/guard6"
            echo 'ip6tables: cannot insert' >&2
            exit 1
        fi
        touch "$TROOT/guard6"
        if [ -f "$TROOT/signal-parent-after-insert6" ]; then
            kill -TERM "$PPID" 2>/dev/null || exit 1
        fi ;;
    '-w -t filter -D FORWARD '*)
        if [ -f "$TROOT/reject-delete" ]; then echo 'ip6tables: unknown comment match' >&2; exit 1; fi
        if [ -f "$TROOT/ip6-delete-error-after-remove" ] && [ -f "$TROOT/guard6" ]; then
            rm -f "$TROOT/guard6"
            echo 'ip6tables: error after removing rule' >&2
            exit 1
        fi
        if [ ! -f "$TROOT/guard6" ]; then echo 'ip6tables: Bad rule (does a matching rule exist in that chain?).' >&2; exit 1; fi
        rm -f "$TROOT/guard6" ;;
    '-w -t filter -S FORWARD')
        if [ -f "$TROOT/reject-guard-list" ]; then echo 'ip6tables: list failed' >&2; exit 2; fi
        if [ -f "$TROOT/guard6" ]; then echo '-A FORWARD -m comment --comment keenproxy-release-guard -j DROP'; else echo '-P FORWARD ACCEPT'; fi ;;
    *) exit 2 ;;
esac
SH
cat > "$fakebin/iptables-restore" <<'SH'
#!/bin/sh
case "$*" in
    --version) echo 'iptables-restore v1.8.11 (nf_tables)' ;;
    '--noflush --test') cat >/dev/null ;;
    *) exit 2 ;;
esac
SH
cp "$fakebin/iptables-restore" "$fakebin/ip6tables-restore"
chmod +x "$fakebin"/*
export PATH="$fakebin:$PATH"

pass=0 fail=0
check() {
    if eval "$2"; then
        printf 'ok: %s\n' "$1"
        pass=$((pass + 1))
    else
        printf 'FAIL: %s :: %s\n' "$1" "$2" >&2
        fail=$((fail + 1))
    fi
}

binary_script() {
    cat <<'INNER'
#!/bin/sh
case "$1" in
  -dry-run)
    if [ -f "$TROOT/nft-plan" ]; then
        printf '# nft -f -\nadd table inet keenproxy\n'
    else
        printf '# jumps\niptables -t nat -I PREROUTING 1 -j KEENPROXY_TCP\n'
    fi ;;
  -check-nft) exit 0 ;;
  -verify-nft) test -f "$TROOT/running" && [ ! -f "$TROOT/reject-verify" ] ;;
  *) exit 2 ;;
esac
INNER
}

controller_script() {
    local generation=${1:-new}
    cat <<INNER
#!/bin/sh
# controller-$generation
set -eu
case "\$1" in
  running|status|check) test -f "\$TROOT/running" ;;
  enabled) test -f "\$TROOT/enabled" ;;
  start)
    if [ "$generation" = new ] && [ -f "\$TROOT/reject-start" ]; then
        echo 'start failed' >&2
        exit 1
    fi
    printf 'running\n' > "\$TROOT/running"
    if [ ! -f "\$TROOT/reject-routing" ]; then touch "\$TROOT/routing"; fi
    printf 'start\n' >> "\$TROOT/actions" ;;
  stop)
    [ ! -f "\$TROOT/reject-stop" ] || { echo 'stop failed' >&2; exit 1; }
    rm -f "\$TROOT/running" "\$TROOT/routing"
    printf 'stop\n' >> "\$TROOT/actions" ;;
  enable) touch "\$TROOT/enabled"; printf 'enable\n' >> "\$TROOT/actions" ;;
  disable) rm -f "\$TROOT/enabled"; printf 'disable\n' >> "\$TROOT/actions" ;;
  *) echo "unknown controller action: \$1" >&2; exit 2 ;;
esac
INNER
}

write_record_digest() {
    local path=$1 version=$2 binary=$3 controller=$4
    {
        printf 'current %s\nprevious \nvariant full\n' "$version"
        set -- $(sha256sum "$binary")
        printf 'binary_sha256 %s\n' "$1"
        set -- $(sha256sum "$controller")
        printf 'controller_sha256 %s\n' "$1"
    } > "$path"
}

new_root() {
    rm -rf "$TROOT" "$proc"
    mkdir -p "$TROOT" "$proc/4242"
    printf 'PPid:\t1\n' > "$proc/4242/status"
    mkdir -p "$base/outside"
    REJECT_UPGRADE_MOVE=0 REJECT_MARKER_LINK=0 TEST_PPID=1
}

make_platform() {
    local platform=$1 root=$TROOT
    if [ "$platform" = entware ]; then
        mkdir -p "$root/opt/bin" "$root/opt/etc/init.d" "$root/opt/sbin" \
            "$root/opt/share/keenproxy" "$root/opt/etc/keenproxy" \
            "$root/opt/var/lib/keenproxy/updates" "$root/opt/etc/ssl/certs" "$root/opt/var/lock"
        cp "$fakebin/iptables" "$fakebin/iptables-restore" "$root/opt/sbin/"
        chmod 755 "$root/opt/sbin/iptables" "$root/opt/sbin/iptables-restore"
        printf '1\n' > "$root/opt/share/keenproxy/raw-only"
        printf '{"enabled":true,"time":"04:30"}\n' > "$root/opt/var/lib/keenproxy/updates/preferences.json"
    else
        mkdir -p "$root/usr/bin" "$root/etc/init.d" "$root/usr/sbin" \
            "$root/usr/share/keenproxy" "$root/etc/keenproxy" \
            "$root/usr/share/keenproxy/updates" "$root/etc/ssl/certs" "$root/var/lock"
        cp "$fakebin/iptables" "$fakebin/iptables-restore" "$fakebin/ip6tables" "$root/usr/sbin/"
        cat > "$root/etc/rc.common" <<'SH'
#!/bin/sh
service=$1
shift
exec sh "$service" "$@"
SH
        chmod 755 "$root/usr/sbin/iptables" "$root/usr/sbin/ip6tables" \
            "$root/usr/sbin/iptables-restore" "$root/etc/rc.common"
        printf '1\n' > "$root/usr/share/keenproxy/raw-only"
        printf '{"enabled":true,"time":"04:30"}\n' > "$root/usr/share/keenproxy/updates/preferences.json"
    fi
}

make_live() {
    local platform=$1 root=$TROOT version=${2:-v1.2.4}
    local install= service= share= generation=old
    if [ "$version" = v1.2.4 ]; then generation=new; fi
    if [ "$platform" = entware ]; then
        install="$root/opt/bin/keenproxy"
        service="$root/opt/etc/init.d/S99keenproxy"
        share="$root/opt/share/keenproxy"
    else
        install="$root/usr/bin/keenproxy"
        service="$root/etc/init.d/keenproxy"
        share="$root/usr/share/keenproxy"
    fi
    binary_script > "$install"
    controller_script "$generation" > "$service"
    chmod 755 "$install" "$service"
    printf 'keenproxy\n' > "$share/package-owner"
    if [ "$platform" = openwrt ]; then
        write_record_digest "$share/release" "$version" "$install" "$service"
    else
        printf 'current %s\nprevious \nvariant full\n' "$version" > "$share/release"
    fi
}

make_apk_stage() {
    local root=$TROOT version=${1:-v1.2.4}
    local stage="$root/usr/share/keenproxy-package/keenproxy"
    rm -rf "$stage"
    mkdir -p "$stage/usr/bin" "$stage/etc/init.d" "$stage/usr/share/keenproxy"
    binary_script > "$stage/usr/bin/keenproxy"
    controller_script new > "$stage/etc/init.d/keenproxy"
    chmod 755 "$stage/usr/bin/keenproxy" "$stage/etc/init.d/keenproxy"
    printf 'keenproxy\n' > "$stage/usr/share/keenproxy/package-owner"
    write_record_digest "$stage/usr/share/keenproxy/release" "$version" \
        "$stage/usr/bin/keenproxy" "$stage/etc/init.d/keenproxy"
}

write_hook() {
    local hook=$1 platform=$2 pkg=$3 out=$4
    {
        printf '#!/bin/sh\npackage=%s\nplatform=%s\nhook=%s\n' "$pkg" "$platform" "$hook"
        cat <<'SEAM'
test_self_pid=$$
mkdir -p "$LIFECYCLE_TEST_PROC/$test_self_pid"
printf 'PPid:\t%s\n' "${LIFECYCLE_TEST_PPID:-1}" > "$LIFECYCLE_TEST_PROC/$test_self_pid/status"
SEAM
        sed -e 's|\[ -z "\$root\${IPKG_INSTROOT:-}" \]|[ -z "${IPKG_INSTROOT:-}" ]|' \
            -e 's|/proc/\$ancestor/status|${LIFECYCLE_TEST_PROC:-/proc}/$ancestor/status|g' \
            -e 's|/proc/sys/|${LIFECYCLE_TEST_PROC:-/proc}/sys/|g' \
            "$lifecycle"
    } > "$out"
    chmod 755 "$out"
    grep -Fq 'if [ "$migration" = 0 ] && [ -z "${IPKG_INSTROOT:-}" ]; then runtime=1; fi' "$out" ||
        { echo 'test seam: runtime substitution failed' >&2; exit 1; }
    grep -Fq '${LIFECYCLE_TEST_PROC:-/proc}/$ancestor/status' "$out" ||
        { echo 'test seam: proc substitution failed' >&2; exit 1; }
    grep -Fq '${LIFECYCLE_TEST_PROC:-/proc}/sys/net/ipv6/conf/*/forwarding' "$out" ||
        { echo 'test seam: sysctl substitution failed' >&2; exit 1; }
}

run_hook() {
    local hook=$1 platform=$2 pkg=$3
    shift 3
    write_hook "$hook" "$platform" "$pkg" "$base/hook.sh"
    PKG_ROOT="$TROOT" KEENPROXY_PACKAGE_MIGRATION="${KEENPROXY_PACKAGE_MIGRATION:-0}" \
        LIFECYCLE_TEST_PROC="$proc" LIFECYCLE_TEST_PPID="${TEST_PPID:-1}" \
        REJECT_UPGRADE_MOVE="${REJECT_UPGRADE_MOVE:-0}" \
        REJECT_MARKER_LINK="${REJECT_MARKER_LINK:-0}" \
        sh "$base/hook.sh" "$@"
}

share_openwrt() { printf '%s\n' "$TROOT/usr/share/keenproxy"; }
lock_openwrt() { printf '%s\n' "$TROOT/var/lock/keenproxy-install.lock"; }

create_hook_marker() {
    local share=$1 work
    mkdir -p "$share"
    work=$(mktemp -d "$share/keenproxy-package.XXXXXX") || return 1
    (
        umask 077
        printf 'package-hook\n' > "$work/hook"
        printf '%s\n' "$work" > "$work/package-install-in-progress"
    )
    ln "$work/package-install-in-progress" "$share/package-install-in-progress"
    MARKER_WORK=$work
}

create_installer_marker() {
    local share=$1 pid=${2:-} work
    mkdir -p "$share"
    work=$(mktemp -d "$share/keenproxy-package.XXXXXX") || return 1
    (
        umask 077
        if [ -n "$pid" ]; then printf '%s\n' "$pid" > "$work/installer.pid"; fi
        printf '%s\n' "$work" > "$work/package-install-in-progress"
    )
    ln "$work/package-install-in-progress" "$share/package-install-in-progress"
    MARKER_WORK=$work
}

create_migration_marker() {
    local share=$1 root=$TROOT pid=${2:-4242} state work
    state="$root/var/run/keenproxy"
    mkdir -p "$share" "$state/action.lock"
    work=$(mktemp -d "$share/keenproxy-package.XXXXXX") || return 1
    (
        umask 077
        printf '%s\n' "$pid" > "$work/installer.pid"
        printf '%s\n' "$work" > "$state/action.lock/owner"
        printf '%s\n' "$work" > "$share/migration-in-progress"
    )
    MIGRATION_WORK=$work
}

enable_ipv6_forwarding() {
    mkdir -p "$proc/sys/net/ipv6/conf/all"
    printf '1\n' > "$proc/sys/net/ipv6/conf/all/forwarding"
}

prefs_preserved() {
    local platform=$1 root=$TROOT
    if [ "$platform" = entware ]; then
        grep -q '04:30' "$root/opt/var/lib/keenproxy/updates/preferences.json" &&
            printf '1\n' | cmp -s - "$root/opt/share/keenproxy/raw-only"
    else
        grep -q '04:30' "$root/usr/share/keenproxy/updates/preferences.json" &&
            printf '1\n' | cmp -s - "$root/usr/share/keenproxy/raw-only"
    fi
}

# --- APK fresh, upgrade, rollback and recovery paths
new_root; make_platform openwrt; make_apk_stage v1.2.4
printf 'schema_version: 1\n' > "$TROOT/etc/keenproxy/config.yaml"
run_hook apk-activate openwrt keenproxy > "$base/apk-fresh.log" 2>&1; rc=$?
check 'APK fresh activates' "[ $rc = 0 ] && [ -x '$TROOT/usr/bin/keenproxy' ]"
check 'APK fresh no transaction state' "[ ! -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ]"
check 'APK fresh preserves preferences and raw-only' "prefs_preserved openwrt"
check 'APK fresh enables and starts service' "[ -f '$TROOT/enabled' ] && [ -f '$TROOT/running' ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled"; : > "$TROOT/actions"
make_apk_stage v1.2.4
run_hook apk-activate openwrt keenproxy > "$base/apk-upgrade.log" 2>&1; rc=$?
check 'APK upgrade succeeds' "[ $rc = 0 ] && grep -q 'current v1.2.4' '$TROOT/usr/share/keenproxy/release'"
check 'APK upgrade cleans transaction state and guard' "[ ! -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && [ ! -e '$TROOT/guard4' ] && [ -f '$TROOT/enabled' ] && [ -f '$TROOT/running' ]"
check 'APK upgrade preserves preferences and raw-only' "prefs_preserved openwrt"

new_root; make_platform openwrt; make_live openwrt v1.2.3
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled"; : > "$TROOT/actions"
make_apk_stage v1.2.4; touch "$TROOT/reject-start"
run_hook apk-activate openwrt keenproxy > "$base/apk-startfail.log" 2>&1; rc=$?
check 'APK failed start rolls back files and service' "[ $rc != 0 ] && grep -q 'current v1.2.3' '$TROOT/usr/share/keenproxy/release' && [ -f '$TROOT/running' ]"
check 'APK failed start clears state after guard release' "[ ! -e '$TROOT/guard4' ] && [ ! -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled"; : > "$TROOT/actions"
make_apk_stage v1.2.4; touch "$TROOT/reject-delete"
run_hook apk-activate openwrt keenproxy > "$base/apk-deletefail.log" 2>&1; rc=$?
check 'APK guard delete failure retains pending state' "[ $rc != 0 ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && [ -e '$TROOT/guard4' ]"
wc -l < "$TROOT/actions" > "$TROOT/actions.before"
rm -f "$TROOT/reject-delete"
run_hook apk-activate openwrt keenproxy > "$base/apk-recover.log" 2>&1; rc=$?
check 'APK guard recovery retry succeeds' "[ $rc = 0 ] && [ ! -e '$TROOT/guard4' ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && [ ! -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ]"
check 'APK guard recovery does not restart running service' "[ -f '$TROOT/running' ] && [ -f '$TROOT/enabled' ] && [ \$(wc -l < '$TROOT/actions') = \$(cat '$TROOT/actions.before') ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled"; : > "$TROOT/actions"
make_apk_stage v1.2.4; touch "$TROOT/reject-routing"
run_hook apk-activate openwrt keenproxy > "$base/apk-routingfail.log" 2>&1; rc=$?
check 'APK routing failure rolls back active files' "[ $rc != 0 ] && grep -q 'current v1.2.3' '$TROOT/usr/share/keenproxy/release'"
check 'APK routing failure retains guard and pending state' "[ -e '$TROOT/guard4' ] && [ -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ]"
rm -f "$TROOT/reject-routing" "$TROOT/guard4" "$TROOT/guard6"; touch "$TROOT/routing"
run_hook apk-activate openwrt keenproxy > "$base/apk-routingretry.log" 2>&1; rc=$?
check 'APK recovery after manual guard release completes activation' "[ $rc = 0 ] && grep -q 'current v1.2.4' '$TROOT/usr/share/keenproxy/release' && [ -f '$TROOT/running' ] && [ ! -e '$TROOT/guard4' ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && [ ! -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3; make_apk_stage v1.2.4
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled" "$TROOT/guard4"; : > "$TROOT/actions"
run_hook apk-activate openwrt keenproxy > "$base/apk-existing-guard.log" 2>&1; rc=$?
check 'APK activation retains marker for an existing guard' "[ $rc != 0 ] && grep -q 'existing forwarding guard must be recovered' '$base/apk-existing-guard.log' && grep -q 'A forwarding guard may remain active' '$base/apk-existing-guard.log' && [ -e '$TROOT/guard4' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && grep -q 'current v1.2.3' '$TROOT/usr/share/keenproxy/release' && [ -f '$TROOT/running' ] && [ ! -s '$TROOT/actions' ]"
check 'APK existing guard failure does not insert a duplicate guard' "[ ! -e '$TROOT/guard-actions' ] || [ ! -s '$TROOT/guard-actions' ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3; make_apk_stage v1.2.4
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled" "$TROOT/guard4"; printf 'iptables: rule check failed\n' > "$TROOT/guard-check-error"; : > "$TROOT/actions"
run_hook apk-activate openwrt keenproxy > "$base/apk-listing-existing-guard.log" 2>&1; rc=$?
check 'APK listing detects existing guard despite rule-check error' "[ $rc != 0 ] && grep -q 'existing forwarding guard must be recovered' '$base/apk-listing-existing-guard.log' && grep -q 'A forwarding guard may remain active' '$base/apk-listing-existing-guard.log' && [ -e '$TROOT/guard4' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ ! -e '$TROOT/guard-actions' ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3; make_apk_stage v1.2.4
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled" "$TROOT/reject-barrier" "$TROOT/partial-barrier4"; : > "$TROOT/actions"
run_hook apk-activate openwrt keenproxy > "$base/apk-insert-leaves-guard.log" 2>&1; rc=$?
check 'APK failed insert leaving a guard retains marker and warning' "[ $rc != 0 ] && grep -q 'could not guard IPv4 forwarding' '$base/apk-insert-leaves-guard.log' && grep -q 'A forwarding guard may remain active' '$base/apk-insert-leaves-guard.log' && [ -e '$TROOT/guard4' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && grep -q 'current v1.2.3' '$TROOT/usr/share/keenproxy/release' && [ -f '$TROOT/running' ] && [ ! -s '$TROOT/actions' ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3; make_apk_stage v1.2.4
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled" "$TROOT/reject-barrier"; : > "$TROOT/actions"
run_hook apk-activate openwrt keenproxy > "$base/apk-insert-clean.log" 2>&1; rc=$?
check 'APK confirmed-absent insert failure clears new marker' "[ $rc != 0 ] && grep -q 'could not guard IPv4 forwarding' '$base/apk-insert-clean.log' && [ ! -e '$TROOT/guard4' ] && [ ! -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ -z \"\$(find '$TROOT/usr/share/keenproxy' -maxdepth 1 -name 'keenproxy-package.*' -print)\" ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && grep -q 'current v1.2.3' '$TROOT/usr/share/keenproxy/release' && [ -f '$TROOT/running' ] && [ ! -s '$TROOT/actions' ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3; make_apk_stage v1.2.4
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled"; printf 'iptables: unknown comment match\n' > "$TROOT/guard-check-error"; : > "$TROOT/actions"
run_hook apk-activate openwrt keenproxy > "$base/apk-probe-error.log" 2>&1; rc=$?
check 'APK guard probe error fails without insertion and retains marker' "[ $rc != 0 ] && grep -q 'could not verify the iptables forwarding guard' '$base/apk-probe-error.log' && grep -q 'A forwarding guard may remain active' '$base/apk-probe-error.log' && [ ! -e '$TROOT/guard4' ] && [ ! -e '$TROOT/guard6' ] && [ ! -e '$TROOT/guard-actions' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && grep -q 'current v1.2.3' '$TROOT/usr/share/keenproxy/release' && [ -f '$TROOT/running' ] && [ ! -s '$TROOT/actions' ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3; make_apk_stage v1.2.4
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled" "$TROOT/reject-guard-list"; : > "$TROOT/actions"
run_hook apk-activate openwrt keenproxy > "$base/apk-list-error.log" 2>&1; rc=$?
check 'APK guard listing error fails without insertion and retains marker' "[ $rc != 0 ] && grep -q 'could not verify the iptables forwarding guard' '$base/apk-list-error.log' && grep -q 'A forwarding guard may remain active' '$base/apk-list-error.log' && [ ! -e '$TROOT/guard4' ] && [ ! -e '$TROOT/guard6' ] && [ ! -e '$TROOT/guard-actions' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && grep -q 'current v1.2.3' '$TROOT/usr/share/keenproxy/release' && [ -f '$TROOT/running' ] && [ ! -s '$TROOT/actions' ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3; make_apk_stage v1.2.4
enable_ipv6_forwarding
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled" "$TROOT/reject-barrier" "$TROOT/reject-delete"; : > "$TROOT/actions"
run_hook apk-activate openwrt keenproxy > "$base/apk-partial-release.log" 2>&1; rc=$?
check 'APK partial guard release failure retains marker and guard' "[ $rc != 0 ] && grep -q 'A forwarding guard may remain active' '$base/apk-partial-release.log' && [ -e '$TROOT/guard6' ] && [ ! -e '$TROOT/guard4' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && grep -q 'current v1.2.3' '$TROOT/usr/share/keenproxy/release' && [ -f '$TROOT/running' ] && [ ! -s '$TROOT/actions' ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3; make_apk_stage v1.2.4
enable_ipv6_forwarding
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled" "$TROOT/reject-barrier" "$TROOT/ip6-delete-error-after-remove"; : > "$TROOT/actions"
run_hook apk-activate openwrt keenproxy > "$base/apk-release-error-absent.log" 2>&1; rc=$?
check 'APK clears new marker when release error still confirms absence' "[ $rc != 0 ] && grep -q 'could not guard IPv4 forwarding' '$base/apk-release-error-absent.log' && grep -q 'could not release ip6tables' '$base/apk-release-error-absent.log' && [ ! -e '$TROOT/guard4' ] && [ ! -e '$TROOT/guard6' ] && [ ! -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && grep -q 'current v1.2.3' '$TROOT/usr/share/keenproxy/release' && [ -f '$TROOT/running' ] && [ ! -s '$TROOT/actions' ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3; make_apk_stage v1.2.4
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled" "$TROOT/signal-parent-after-insert4"; : > "$TROOT/actions"
sha256sum "$TROOT/usr/bin/keenproxy" "$TROOT/etc/init.d/keenproxy" \
    "$TROOT/usr/share/keenproxy/release" "$TROOT/usr/share/keenproxy/package-owner" > "$base/term-ipv4.before"
run_hook apk-activate openwrt keenproxy > "$base/apk-term-ipv4.log" 2>&1; rc=$?
check 'APK TERM after IPv4 guard insert retains marker and guard' "[ $rc != 0 ] && [ -e '$TROOT/guard4' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ -n \"\$(find '$TROOT/usr/share/keenproxy' -maxdepth 1 -name 'keenproxy-package.*' -print)\" ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && grep -q 'current v1.2.3' '$TROOT/usr/share/keenproxy/release' && [ -f '$TROOT/running' ] && [ ! -s '$TROOT/actions' ]"
check 'APK TERM IPv4 fixture gives one guard warning' "[ \$(grep -c 'A forwarding guard may remain active' '$base/apk-term-ipv4.log') = 1 ]"
run_hook apk-remove openwrt keenproxy > "$base/apk-term-ipv4-remove.log" 2>&1; rc=$?
sha256sum "$TROOT/usr/bin/keenproxy" "$TROOT/etc/init.d/keenproxy" \
    "$TROOT/usr/share/keenproxy/release" "$TROOT/usr/share/keenproxy/package-owner" > "$base/term-ipv4.after"
check 'APK removal after TERM guard insert refuses while guard remains' "[ $rc != 0 ] && grep -q 'a forwarding guard remains active' '$base/apk-term-ipv4-remove.log' && grep -q 'A forwarding guard may remain active' '$base/apk-term-ipv4-remove.log' && cmp -s '$base/term-ipv4.before' '$base/term-ipv4.after' && [ -e '$TROOT/guard4' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ -n \"\$(find '$TROOT/usr/share/keenproxy' -maxdepth 1 -name 'keenproxy-package.*' -print)\" ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && [ -f '$TROOT/running' ] && [ -f '$TROOT/enabled' ] && [ ! -s '$TROOT/actions' ]"
rm -f "$TROOT/guard4"
run_hook apk-remove openwrt keenproxy > "$base/apk-term-ipv4-remove-clean.log" 2>&1; rc=$?
check 'APK clean recovery removal succeeds after retained guard is gone' "[ $rc = 0 ] && [ ! -e '$TROOT/usr/bin/keenproxy' ] && [ ! -e '$TROOT/etc/init.d/keenproxy' ] && [ ! -e '$TROOT/usr/share/keenproxy/release' ] && [ ! -e '$TROOT/usr/share/keenproxy/package-owner' ] && [ ! -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ -z \"\$(find '$TROOT/usr/share/keenproxy' -maxdepth 1 -name 'keenproxy-package.*' -print)\" ] && [ ! -e '$TROOT/running' ] && [ ! -e '$TROOT/enabled' ] && grep -Fx stop '$TROOT/actions' && grep -Fx disable '$TROOT/actions' && prefs_preserved openwrt"

new_root; make_platform openwrt; make_live openwrt v1.2.3; make_apk_stage v1.2.4
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled" "$TROOT/signal-parent-after-insert4"; : > "$TROOT/actions"
run_hook apk-activate openwrt keenproxy > "$base/apk-interrupted-stopped.log" 2>&1 || :
rm -f "$TROOT/running" "$TROOT/routing"
sha256sum "$TROOT/usr/bin/keenproxy" "$TROOT/etc/init.d/keenproxy" \
    "$TROOT/usr/share/keenproxy/release" "$TROOT/usr/share/keenproxy/package-owner" > "$base/retry-apk.before"
run_hook apk-activate openwrt keenproxy > "$base/apk-stopped-retry-refuse.log" 2>&1; rc=$?
sha256sum "$TROOT/usr/bin/keenproxy" "$TROOT/etc/init.d/keenproxy" \
    "$TROOT/usr/share/keenproxy/release" "$TROOT/usr/share/keenproxy/package-owner" > "$base/retry-apk.after"
check 'APK stopped-service retry refuses retained marker with guard' "[ $rc != 0 ] && grep -q 'a forwarding guard remains active' '$base/apk-stopped-retry-refuse.log' && grep -q 'A forwarding guard may remain active' '$base/apk-stopped-retry-refuse.log' && cmp -s '$base/retry-apk.before' '$base/retry-apk.after' && [ -e '$TROOT/guard4' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ -n \"\$(find '$TROOT/usr/share/keenproxy' -maxdepth 1 -name 'keenproxy-package.*' -print)\" ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && [ ! -e '$TROOT/running' ] && [ -f '$TROOT/enabled' ] && [ ! -s '$TROOT/actions' ]"
rm -f "$TROOT/guard4"
run_hook apk-activate openwrt keenproxy > "$base/apk-stopped-retry-clean.log" 2>&1; rc=$?
check 'APK stopped-service clean retry consumes marker after guard is gone' "[ $rc = 0 ] && grep -q 'current v1.2.4' '$TROOT/usr/share/keenproxy/release' && [ ! -e '$TROOT/guard4' ] && [ ! -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ -z \"\$(find '$TROOT/usr/share/keenproxy' -maxdepth 1 -name 'keenproxy-package.*' -print)\" ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && [ ! -e '$TROOT/running' ] && [ -f '$TROOT/enabled' ] && [ ! -s '$TROOT/actions' ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3; make_apk_stage v1.2.4
enable_ipv6_forwarding
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled" "$TROOT/signal-parent-after-insert6"; : > "$TROOT/actions"
run_hook apk-activate openwrt keenproxy > "$base/apk-term-ipv6.log" 2>&1; rc=$?
check 'APK TERM after IPv6 guard insert retains marker and guard' "[ $rc != 0 ] && [ -e '$TROOT/guard6' ] && [ ! -e '$TROOT/guard4' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ -n \"\$(find '$TROOT/usr/share/keenproxy' -maxdepth 1 -name 'keenproxy-package.*' -print)\" ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && grep -q 'current v1.2.3' '$TROOT/usr/share/keenproxy/release' && [ -f '$TROOT/running' ] && [ ! -s '$TROOT/actions' ]"
check 'APK TERM IPv6 fixture gives one guard warning' "[ \$(grep -c 'A forwarding guard may remain active' '$base/apk-term-ipv6.log') = 1 ]"
run_hook apk-remove openwrt keenproxy > "$base/apk-term-ipv6-remove.log" 2>&1; rc=$?
check 'APK removal after IPv6 TERM guard insert refuses while guard remains' "[ $rc != 0 ] && grep -q 'a forwarding guard remains active' '$base/apk-term-ipv6-remove.log' && [ -e '$TROOT/guard6' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && grep -q 'current v1.2.3' '$TROOT/usr/share/keenproxy/release' && [ -f '$TROOT/running' ] && [ -f '$TROOT/enabled' ] && [ ! -s '$TROOT/actions' ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3; make_apk_stage v1.2.4
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled" "$TROOT/flow-offloading"; : > "$TROOT/actions"
run_hook apk-activate openwrt keenproxy > "$base/apk-flow-offload-clean.log" 2>&1; rc=$?
check 'APK early setup failure clears new marker when no guard exists' "[ $rc != 0 ] && grep -q 'disable OpenWrt flow offloading' '$base/apk-flow-offload-clean.log' && [ ! -e '$TROOT/guard4' ] && [ ! -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ -z \"\$(find '$TROOT/usr/share/keenproxy' -maxdepth 1 -name 'keenproxy-package.*' -print)\" ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && grep -q 'current v1.2.3' '$TROOT/usr/share/keenproxy/release' && [ -f '$TROOT/running' ] && [ ! -s '$TROOT/actions' ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3; make_apk_stage v1.2.4
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled" "$TROOT/flow-offloading" "$TROOT/guard4"; : > "$TROOT/actions"
run_hook apk-activate openwrt keenproxy > "$base/apk-flow-offload-guard.log" 2>&1; rc=$?
check 'APK early setup failure retains marker for existing guard' "[ $rc != 0 ] && grep -q 'disable OpenWrt flow offloading' '$base/apk-flow-offload-guard.log' && grep -q 'A forwarding guard may remain active' '$base/apk-flow-offload-guard.log' && [ -e '$TROOT/guard4' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && grep -q 'current v1.2.3' '$TROOT/usr/share/keenproxy/release' && [ -f '$TROOT/running' ] && [ ! -s '$TROOT/actions' ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3; make_apk_stage v1.2.4
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled"; rm "$TROOT/usr/sbin/ip6tables"; : > "$TROOT/actions"
run_hook apk-activate openwrt keenproxy > "$base/apk-no-ip6tables.log" 2>&1; rc=$?
check 'APK supports missing ip6tables when IPv6 forwarding is disabled' "[ $rc = 0 ] && grep -q 'current v1.2.4' '$TROOT/usr/share/keenproxy/release' && [ -f '$TROOT/running' ] && [ ! -e '$TROOT/guard4' ] && [ ! -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ]"

# --- Transaction ownership, protected PID ancestry and concurrent installer exclusion
new_root; make_platform openwrt; make_apk_stage v1.2.4
create_installer_marker "$(share_openwrt)" 4242
mkdir "$(lock_openwrt)"
TEST_PPID=4242 run_hook apk-activate openwrt keenproxy > "$base/apk-parent.log" 2>&1; rc=$?
check 'APK accepts locked parent transaction with live ancestor PID' "[ $rc = 0 ] && grep -q 'current v1.2.4' '$TROOT/usr/share/keenproxy/release' && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ -d '$MARKER_WORK' ]"
check 'APK parent transaction preserves preferences and raw-only' "prefs_preserved openwrt"

new_root; make_platform openwrt; make_apk_stage v1.2.4
create_installer_marker "$(share_openwrt)" 9999
mkdir "$(lock_openwrt)"
TEST_PPID=4242 run_hook apk-activate openwrt keenproxy > "$base/apk-stale-locked.log" 2>&1; rc=$?
check 'APK rejects locked marker with non-ancestor PID' "[ $rc != 0 ] && grep -q 'unsafe or stale package installer transaction marker' '$base/apk-stale-locked.log' && [ ! -e '$TROOT/usr/bin/keenproxy' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ]"
check 'APK rejected locked marker does not mutate configuration' "[ ! -e '$TROOT/etc/keenproxy/config.yaml' ]"

new_root; make_platform openwrt; make_apk_stage v1.2.4
create_installer_marker "$(share_openwrt)"
mkdir "$(lock_openwrt)"
TEST_PPID=4242 run_hook apk-activate openwrt keenproxy > "$base/apk-no-pid-locked.log" 2>&1; rc=$?
check 'APK rejects marker and lock without installer PID' "[ $rc != 0 ] && grep -q 'unsafe or stale package installer transaction marker' '$base/apk-no-pid-locked.log' && [ ! -e '$TROOT/usr/bin/keenproxy' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ]"

new_root; make_platform openwrt; make_apk_stage v1.2.4
create_installer_marker "$(share_openwrt)" 9999
TEST_PPID=4242 run_hook apk-activate openwrt keenproxy > "$base/apk-orphan-stale.log" 2>&1; rc=$?
check 'APK recovers orphan marker with stale PID when no lock is held' "[ $rc = 0 ] && [ ! -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ -d '$MARKER_WORK' ] && grep -q 'current v1.2.4' '$TROOT/usr/share/keenproxy/release'"

new_root; make_platform openwrt; make_apk_stage v1.2.4
create_installer_marker "$(share_openwrt)"
TEST_PPID=4242 run_hook apk-activate openwrt keenproxy > "$base/apk-legacy-orphan.log" 2>&1; rc=$?
check 'APK recovers legacy orphan marker without PID when no lock is held' "[ $rc = 0 ] && [ ! -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ -d '$MARKER_WORK' ]"

new_root; make_platform openwrt; make_apk_stage v1.2.4
create_installer_marker "$(share_openwrt)" 4242
chmod 660 "$MARKER_WORK/installer.pid"
mkdir "$(lock_openwrt)"
TEST_PPID=4242 run_hook apk-activate openwrt keenproxy > "$base/apk-pid-mode.log" 2>&1; rc=$?
check 'APK rejects group-writable installer PID even for live ancestor' "[ $rc != 0 ] && grep -q 'unsafe or stale package installer transaction marker' '$base/apk-pid-mode.log' && [ ! -e '$TROOT/usr/bin/keenproxy' ]"

new_root; make_platform openwrt; make_apk_stage v1.2.4
create_installer_marker "$(share_openwrt)" abc
run_hook apk-activate openwrt keenproxy > "$base/apk-pid-malformed.log" 2>&1; rc=$?
check 'APK rejects malformed installer PID' "[ $rc != 0 ] && grep -q 'unsafe or stale package installer transaction marker' '$base/apk-pid-malformed.log' && [ ! -e '$TROOT/usr/bin/keenproxy' ]"

new_root; make_platform openwrt; make_apk_stage v1.2.4
create_installer_marker "$(share_openwrt)" 4242
rm "$MARKER_WORK/installer.pid"
ln -s /dev/null "$MARKER_WORK/installer.pid"
run_hook apk-activate openwrt keenproxy > "$base/apk-pid-link.log" 2>&1; rc=$?
check 'APK rejects symlinked installer PID' "[ $rc != 0 ] && grep -q 'unsafe or stale package installer transaction marker' '$base/apk-pid-link.log'"

new_root; make_platform openwrt; make_apk_stage v1.2.4
ln -s /dev/null "$TROOT/usr/share/keenproxy/package-install-in-progress"
run_hook apk-activate openwrt keenproxy > "$base/apk-badmarker.log" 2>&1; rc=$?
check 'APK rejects symlinked transaction marker' "[ $rc != 0 ] && grep -q 'unsafe or stale package installer transaction marker' '$base/apk-badmarker.log' && [ ! -e '$TROOT/usr/bin/keenproxy' ]"

new_root; make_platform openwrt; make_apk_stage v1.2.4
mkdir "$(lock_openwrt)"
run_hook apk-activate openwrt keenproxy > "$base/apk-lock.log" 2>&1; rc=$?
check 'APK direct activation refuses installer lock before config mutation' "[ $rc != 0 ] && grep -q 'installer lock is in use' '$base/apk-lock.log' && [ ! -e '$TROOT/etc/keenproxy/config.yaml' ] && [ ! -e '$TROOT/usr/bin/keenproxy' ] && [ ! -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ]"

new_root; make_platform openwrt; make_apk_stage v1.2.4
REJECT_MARKER_LINK=1 TEST_PPID=4242 run_hook apk-activate openwrt keenproxy > "$base/apk-marker-race.log" 2>&1; rc=$?
check 'APK reserves transaction before creating starter configuration' "[ $rc != 0 ] && grep -q 'another package transaction is active' '$base/apk-marker-race.log' && [ ! -e '$TROOT/etc/keenproxy/config.yaml' ] && [ ! -e '$TROOT/usr/bin/keenproxy' ] && [ -z \"\$(find '$TROOT/usr/share/keenproxy' -maxdepth 1 -name 'keenproxy-package.*' -print)\" ]"

new_root; make_platform openwrt; make_apk_stage v1.2.4
rmdir "$TROOT/etc/keenproxy"
ln -s "$base/outside" "$TROOT/etc/keenproxy"
run_hook apk-activate openwrt keenproxy > "$base/apk-config-fail.log" 2>&1; rc=$?
check 'APK failed config creation rolls back hook marker' "[ $rc != 0 ] && [ -z \"\$(find '$TROOT/usr/share/keenproxy' -maxdepth 1 -name 'package-install-in-progress' -print)\" ] && [ -z \"\$(find '$TROOT/usr/share/keenproxy' -maxdepth 1 -name 'keenproxy-package.*' -print)\" ] && [ ! -e '$TROOT/usr/bin/keenproxy' ]"

# --- APK recovery validation and failure reporting
new_root; make_platform openwrt; make_live openwrt v1.2.4
make_apk_stage v1.2.4
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled" "$TROOT/guard4"; : > "$TROOT/actions"
create_hook_marker "$(share_openwrt)"
printf 'start 0 1\n' > "$TROOT/usr/share/keenproxy/.package-upgrade"
run_hook apk-activate openwrt keenproxy > "$base/apk-invalid-upgrade.log" 2>&1; rc=$?
check 'APK recovery rejects impossible start state' "[ $rc != 0 ] && grep -q 'invalid upgrade state' '$base/apk-invalid-upgrade.log' && grep -q 'A forwarding guard may remain active' '$base/apk-invalid-upgrade.log'"
check 'APK invalid upgrade state retains guard, marker and state' "[ -e '$TROOT/guard4' ] && [ -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ]"

new_root; make_platform openwrt; make_live openwrt v1.2.4
make_apk_stage v1.2.4
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled" "$TROOT/guard4"
printf 'start 1 0\n' > "$TROOT/usr/share/keenproxy/.package-upgrade"
rm -f "$TROOT/routing"
run_hook apk-activate openwrt keenproxy > "$base/apk-recovery-routefail.log" 2>&1; rc=$?
check 'APK recovery route failure warns about retained guard' "[ $rc != 0 ] && grep -q 'pending package recovery' '$base/apk-recovery-routefail.log' && grep -q 'A forwarding guard may remain active' '$base/apk-recovery-routefail.log'"
check 'APK recovery failure does not claim new files were not activated' "! grep -q 'New APK files were not activated' '$base/apk-recovery-routefail.log'"
check 'APK recovery route failure retains guard and state' "[ -e '$TROOT/guard4' ] && [ -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ]"
check 'APK recovery failure keeps active release' "grep -q 'current v1.2.4' '$TROOT/usr/share/keenproxy/release'"
touch "$TROOT/routing"
run_hook apk-activate openwrt keenproxy > "$base/apk-recovery-retry.log" 2>&1; rc=$?
check 'APK recovery retry clears guard, state and marker' "[ $rc = 0 ] && [ ! -e '$TROOT/guard4' ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && [ ! -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ]"

new_root; make_platform openwrt; make_live openwrt v1.2.4
make_apk_stage v1.2.4
rmdir "$TROOT/etc/keenproxy"
ln -s "$base/outside" "$TROOT/etc/keenproxy"
run_hook apk-activate openwrt keenproxy > "$base/apk-already-active.log" 2>&1; rc=$?
check 'APK already-active failure does not claim new files were not activated' "[ $rc != 0 ] && ! grep -q 'New APK files were not activated' '$base/apk-already-active.log' && grep -q 'could not create the starter configuration' '$base/apk-already-active.log'"
check 'APK already-active failure leaves active files and no marker' "grep -q 'current v1.2.4' '$TROOT/usr/share/keenproxy/release' && [ ! -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ]"

# --- Atomic upgrade state publication and guard preservation
new_root; make_platform openwrt; make_live openwrt v1.2.3
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled"
make_apk_stage v1.2.4
REJECT_UPGRADE_MOVE=1 run_hook apk-activate openwrt keenproxy > "$base/apk-publishfail.log" 2>&1; rc=$?
check 'APK upgrade state publication failure leaves no state or temp file' "[ $rc != 0 ] && grep -q 'could not record the guarded upgrade' '$base/apk-publishfail.log' && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && [ -z \"\$(find '$TROOT/usr/share/keenproxy' -maxdepth 1 -name '.package-upgrade.*' -print)\" ]"
check 'APK publication failure releases guard and keeps service intact' "[ ! -e '$TROOT/guard4' ] && [ ! -e '$TROOT/guard6' ] && [ -f '$TROOT/running' ] && grep -q 'current v1.2.3' '$TROOT/usr/share/keenproxy/release'"

new_root; make_platform openwrt; make_live openwrt v1.2.3
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled"
make_apk_stage v1.2.4
touch "$TROOT/reject-delete"
REJECT_UPGRADE_MOVE=1 run_hook apk-activate openwrt keenproxy > "$base/apk-publish-guard.log" 2>&1; rc=$?
check 'APK publication failure preserves guard when release fails' "[ $rc != 0 ] && grep -q 'A forwarding guard may remain active' '$base/apk-publish-guard.log' && [ -e '$TROOT/guard4' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ]"
check 'APK publication failure leaves no poisoned upgrade state' "[ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && [ -z \"\$(find '$TROOT/usr/share/keenproxy' -maxdepth 1 -name '.package-upgrade.*' -print)\" ]"

# --- APK removal state resolution
new_root; make_platform openwrt; make_live openwrt v1.2.3
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled"; : > "$TROOT/actions"
printf 'start 1 0\n' > "$TROOT/usr/share/keenproxy/.package-upgrade"
run_hook apk-remove openwrt keenproxy > "$base/apk-remove-pending.log" 2>&1; rc=$?
check 'APK remove refuses pending guard recovery' "[ $rc != 0 ] && grep -q 'finish the pending package update' '$base/apk-remove-pending.log' && [ -f '$TROOT/usr/bin/keenproxy' ] && [ -e '$TROOT/usr/share/keenproxy/.package-upgrade' ]"
rm -f "$TROOT/usr/share/keenproxy/.package-upgrade"
run_hook apk-remove openwrt keenproxy > "$base/apk-remove.log" 2>&1; rc=$?
check 'APK remove stops and removes owned files' "[ $rc = 0 ] && [ ! -e '$TROOT/usr/bin/keenproxy' ] && [ ! -e '$TROOT/etc/init.d/keenproxy' ] && [ ! -e '$TROOT/enabled' ] && [ ! -f '$TROOT/running' ]"
check 'APK remove preserves preferences and raw-only' "prefs_preserved openwrt"

new_root; make_platform openwrt; make_apk_stage v1.2.4
create_hook_marker "$(share_openwrt)"
run_hook apk-remove openwrt keenproxy > "$base/apk-remove-hookmarker.log" 2>&1; rc=$?
check 'APK remove resolves hook marker after verifying clean absence' "[ $rc = 0 ] && [ ! -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ ! -d '$MARKER_WORK' ]"

new_root; make_platform openwrt; make_apk_stage v1.2.4
create_installer_marker "$(share_openwrt)" 9999
run_hook apk-remove openwrt keenproxy > "$base/apk-remove-orphan.log" 2>&1; rc=$?
check 'APK remove resolves orphan marker only with clean absence' "[ $rc = 0 ] && [ ! -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ -d '$MARKER_WORK' ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3
rm -f "$TROOT/usr/share/keenproxy/package-owner" "$TROOT/usr/share/keenproxy/release"
create_hook_marker "$(share_openwrt)"
run_hook apk-remove openwrt keenproxy > "$base/apk-remove-partial.log" 2>&1; rc=$?
check 'APK remove rejects unowned live paths and retains marker' "[ $rc != 0 ] && grep -q 'refusing to remove unmanaged or partial' '$base/apk-remove-partial.log' && [ -e '$TROOT/usr/bin/keenproxy' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ]"

new_root; make_platform openwrt; make_apk_stage v1.2.4
create_hook_marker "$(share_openwrt)"
printf 'start 1 0\n' > "$TROOT/usr/share/keenproxy/.package-upgrade"; touch "$TROOT/guard4"
run_hook apk-remove openwrt keenproxy > "$base/apk-remove-orphan-guard.log" 2>&1; rc=$?
check 'APK remove rejects pending orphan guard and retains state' "[ $rc != 0 ] && grep -q 'A forwarding guard may remain active' '$base/apk-remove-orphan-guard.log' && [ -e '$TROOT/guard4' ] && [ -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ]"

new_root; make_platform openwrt; make_apk_stage v1.2.4
create_hook_marker "$(share_openwrt)"; touch "$TROOT/guard4"
run_hook apk-remove openwrt keenproxy > "$base/apk-remove-live-guard.log" 2>&1; rc=$?
check 'APK remove detects a live forwarding guard without state file' "[ $rc != 0 ] && grep -q 'a forwarding guard remains active' '$base/apk-remove-live-guard.log' && [ -e '$TROOT/guard4' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ]"

new_root; make_platform openwrt; make_apk_stage v1.2.4
create_hook_marker "$(share_openwrt)"; touch "$TROOT/reject-guard-check"
run_hook apk-remove openwrt keenproxy > "$base/apk-remove-guardcheck.log" 2>&1; rc=$?
check 'APK remove fails closed when guard absence cannot be verified' "[ $rc != 0 ] && grep -q 'cannot verify that the forwarding guard is absent' '$base/apk-remove-guardcheck.log' && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ]"

new_root; make_platform openwrt
create_installer_marker "$(share_openwrt)" 4242
mkdir "$(lock_openwrt)"
TEST_PPID=4242 run_hook apk-remove openwrt keenproxy > "$base/apk-remove-parent.log" 2>&1; rc=$?
check 'APK remove retains parent transaction state on clean rollback removal' "[ $rc = 0 ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ -d '$MARKER_WORK' ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3
create_migration_marker "$(share_openwrt)" 4242; touch "$TROOT/guard4"
TEST_PPID=4242 run_hook apk-remove openwrt keenproxy > "$base/apk-remove-migration-owned.log" 2>&1; rc=$?
check 'APK owned migration rollback ignores installer-owned guard' "[ $rc = 0 ] && [ ! -e '$TROOT/usr/bin/keenproxy' ] && [ ! -e '$TROOT/etc/init.d/keenproxy' ] && [ -e '$TROOT/guard4' ] && [ -e '$TROOT/usr/share/keenproxy/migration-in-progress' ] && [ -d '$MIGRATION_WORK' ]"

new_root; make_platform openwrt; make_apk_stage v1.2.4
printf 'unmanaged binary\n' > "$TROOT/usr/bin/keenproxy"
run_hook apk-remove openwrt keenproxy > "$base/apk-remove-foreign.log" 2>&1; rc=$?
check 'APK remove forgets rejected first activation over foreign files' "[ $rc = 0 ] && grep -qx 'unmanaged binary' '$TROOT/usr/bin/keenproxy' && [ ! -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ]"

new_root; make_platform openwrt; make_apk_stage v1.2.4
printf 'unmanaged binary\n' > "$TROOT/usr/bin/keenproxy"
create_hook_marker "$(share_openwrt)"
run_hook apk-remove openwrt keenproxy > "$base/apk-remove-foreign-marker.log" 2>&1; rc=$?
check 'APK remove rejects foreign files when a retained marker exists' "[ $rc != 0 ] && grep -q 'refusing to remove unmanaged or partial' '$base/apk-remove-foreign-marker.log' && grep -qx 'unmanaged binary' '$TROOT/usr/bin/keenproxy' && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ]"

new_root; make_platform openwrt; make_apk_stage v1.2.4
create_hook_marker "$(share_openwrt)"
rm "$TROOT/usr/sbin/ip6tables"
run_hook apk-remove openwrt keenproxy > "$base/apk-remove-no-ip6tables.log" 2>&1; rc=$?
check 'APK remove fails closed for retained marker with missing IPv6 family' "[ $rc != 0 ] && grep -q 'cannot verify that the forwarding guard is absent' '$base/apk-remove-no-ip6tables.log' && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ]"

new_root; make_platform openwrt; make_apk_stage v1.2.4
create_hook_marker "$(share_openwrt)"
rm "$TROOT/usr/sbin/iptables"
run_hook apk-remove openwrt keenproxy > "$base/apk-remove-no-iptables.log" 2>&1; rc=$?
check 'APK remove fails closed for retained marker with missing IPv4 family' "[ $rc != 0 ] && grep -q 'cannot verify that the forwarding guard is absent' '$base/apk-remove-no-iptables.log' && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ]"

new_root; make_platform openwrt; make_apk_stage v1.2.4
create_hook_marker "$(share_openwrt)"
touch "$TROOT/reject-guard-list"
run_hook apk-remove openwrt keenproxy > "$base/apk-remove-list-fail.log" 2>&1; rc=$?
check 'APK remove fails closed when guard listing fails' "[ $rc != 0 ] && grep -q 'cannot verify that the forwarding guard is absent' '$base/apk-remove-list-fail.log' && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ]"

new_root; make_platform openwrt; make_apk_stage v1.2.4
create_hook_marker "$(share_openwrt)"
printf 'iptables: unknown comment match\n' > "$TROOT/guard-check-error"
run_hook apk-remove openwrt keenproxy > "$base/apk-remove-check-error.log" 2>&1; rc=$?
check 'APK remove fails closed on indeterminate rule check status' "[ $rc != 0 ] && grep -q 'cannot verify that the forwarding guard is absent' '$base/apk-remove-check-error.log' && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ]"

new_root; make_platform openwrt; make_apk_stage v1.2.4
create_hook_marker "$(share_openwrt)"; touch "$TROOT/guard4"
printf 'iptables: rule check failed\n' > "$TROOT/guard-check-error"
run_hook apk-remove openwrt keenproxy > "$base/apk-remove-listing-guard.log" 2>&1; rc=$?
check 'APK remove detects guard from listing even when rule check fails' "[ $rc != 0 ] && grep -q 'a forwarding guard remains active' '$base/apk-remove-listing-guard.log' && [ -e '$TROOT/guard4' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ]"

new_root; make_platform openwrt; make_apk_stage v1.2.4
create_migration_marker "$(share_openwrt)" 4242; touch "$TROOT/guard4"
TEST_PPID=4242 run_hook apk-remove openwrt keenproxy > "$base/apk-remove-migration.log" 2>&1; rc=$?
check 'APK remove allows installer-owned guard during valid live migration' "[ $rc = 0 ] && [ -e '$TROOT/guard4' ] && [ -e '$TROOT/usr/share/keenproxy/migration-in-progress' ] && [ -e '$TROOT/var/run/keenproxy/action.lock/owner' ] && [ -d '$MIGRATION_WORK' ] && [ ! -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ]"

new_root; make_platform openwrt; make_apk_stage v1.2.4
create_migration_marker "$(share_openwrt)" 4242; touch "$TROOT/guard4"
printf 'foreign binary\n' > "$TROOT/usr/bin/keenproxy"
TEST_PPID=4242 run_hook apk-remove openwrt keenproxy > "$base/apk-remove-migration-files.log" 2>&1; rc=$?
check 'APK remove rejects live files during valid migration' "[ $rc != 0 ] && grep -q 'during migration' '$base/apk-remove-migration-files.log' && grep -qx 'foreign binary' '$TROOT/usr/bin/keenproxy' && [ -e '$TROOT/guard4' ] && [ -e '$TROOT/usr/share/keenproxy/migration-in-progress' ]"

new_root; make_platform openwrt; make_apk_stage v1.2.4
create_migration_marker "$(share_openwrt)" 4242; touch "$TROOT/guard4"
printf 'start 1 0\n' > "$TROOT/usr/share/keenproxy/.package-upgrade"
TEST_PPID=4242 run_hook apk-remove openwrt keenproxy > "$base/apk-remove-migration-upgrade.log" 2>&1; rc=$?
check 'APK remove rejects pending upgrade state during valid migration' "[ $rc != 0 ] && grep -q 'during migration' '$base/apk-remove-migration-upgrade.log' && [ -e '$TROOT/guard4' ] && [ -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && [ -e '$TROOT/usr/share/keenproxy/migration-in-progress' ]"

# --- IPK and Entware lifecycle paths
new_root; make_platform openwrt; make_live openwrt v1.2.3
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled"; : > "$TROOT/actions"
run_hook ipk-preinst openwrt keenproxy > "$base/ipk-pre.log" 2>&1; rc=$?
check 'IPK preinst guards forwarding and records state' "[ $rc = 0 ] && [ -e '$TROOT/guard4' ] && [ -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && [ ! -e '$TROOT/running' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ]"
make_live openwrt v1.2.4
run_hook ipk-postinst openwrt keenproxy > "$base/ipk-post.log" 2>&1; rc=$?
check 'IPK postinst activates and clears state' "[ $rc = 0 ] && grep -q 'current v1.2.4' '$TROOT/usr/share/keenproxy/release' && [ -f '$TROOT/running' ] && [ ! -e '$TROOT/guard4' ] && [ ! -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ]"
check 'IPK upgrade preserves preferences and raw-only' "prefs_preserved openwrt"

new_root; make_platform openwrt; make_live openwrt v1.2.3
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled"; : > "$TROOT/actions"
run_hook ipk-preinst openwrt keenproxy > "$base/ipk-pre2.log" 2>&1
make_live openwrt v1.2.4; touch "$TROOT/reject-start"
run_hook ipk-postinst openwrt keenproxy > "$base/ipk-postfail.log" 2>&1; rc=$?
check 'IPK failed postinst retains guard and pending state' "[ $rc != 0 ] && [ -e '$TROOT/guard4' ] && [ -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ]"
rm -f "$TROOT/reject-start"
run_hook ipk-postinst openwrt keenproxy > "$base/ipk-postretry.log" 2>&1; rc=$?
check 'IPK configure retry recovers and clears state' "[ $rc = 0 ] && [ -f '$TROOT/running' ] && [ ! -e '$TROOT/guard4' ] && [ ! -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled"; : > "$TROOT/actions"
create_installer_marker "$(share_openwrt)" 4242
mkdir "$(lock_openwrt)"
TEST_PPID=4242 run_hook ipk-preinst openwrt keenproxy > "$base/ipk-parent-pre.log" 2>&1; rc=$?
check 'IPK preinst accepts locked parent transaction with live PID' "[ $rc = 0 ] && [ -e '$TROOT/guard4' ] && [ -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ -d '$MARKER_WORK' ]"
make_live openwrt v1.2.4
TEST_PPID=4242 run_hook ipk-postinst openwrt keenproxy > "$base/ipk-parent-post.log" 2>&1; rc=$?
check 'IPK postinst preserves parent transaction state' "[ $rc = 0 ] && [ ! -e '$TROOT/guard4' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ -d '$MARKER_WORK' ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled"; : > "$TROOT/actions"
create_installer_marker "$(share_openwrt)" 9999
mkdir "$(lock_openwrt)"
TEST_PPID=4242 run_hook ipk-preinst openwrt keenproxy > "$base/ipk-locked-stale.log" 2>&1; rc=$?
check 'IPK rejects locked parent marker with non-ancestor PID' "[ $rc != 0 ] && grep -q 'unsafe or stale package installer transaction marker' '$base/ipk-locked-stale.log' && [ -f '$TROOT/running' ] && [ ! -e '$TROOT/guard4' ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ]"

new_root; make_platform openwrt
run_hook ipk-preinst openwrt keenproxy > "$base/ipk-fresh-pre.log" 2>&1; rc=$?
check 'IPK fresh preinst reserves transaction before unpack' "[ $rc = 0 ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ]"
make_live openwrt v1.2.4
run_hook ipk-postinst openwrt keenproxy > "$base/ipk-fresh-post.log" 2>&1; rc=$?
check 'IPK fresh postinst activates and clears transaction' "[ $rc = 0 ] && [ -f '$TROOT/running' ] && [ -f '$TROOT/enabled' ] && [ ! -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ]"
check 'IPK fresh preserves preferences and raw-only' "prefs_preserved openwrt"

new_root; make_platform openwrt; make_live openwrt v1.2.3
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled" "$TROOT/signal-parent-after-insert4"; : > "$TROOT/actions"
sha256sum "$TROOT/usr/bin/keenproxy" "$TROOT/etc/init.d/keenproxy" \
    "$TROOT/usr/share/keenproxy/release" "$TROOT/usr/share/keenproxy/package-owner" > "$base/ipk-term.before"
run_hook ipk-preinst openwrt keenproxy > "$base/ipk-term-preinst.log" 2>&1; rc=$?
sha256sum "$TROOT/usr/bin/keenproxy" "$TROOT/etc/init.d/keenproxy" \
    "$TROOT/usr/share/keenproxy/release" "$TROOT/usr/share/keenproxy/package-owner" > "$base/ipk-term.after-preinst"
check 'IPK preinst TERM after guard insert retains marker and guard' "[ $rc != 0 ] && [ -e '$TROOT/guard4' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ -n \"\$(find '$TROOT/usr/share/keenproxy' -maxdepth 1 -name 'keenproxy-package.*' -print)\" ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && cmp -s '$base/ipk-term.before' '$base/ipk-term.after-preinst' && [ -f '$TROOT/running' ] && [ -f '$TROOT/enabled' ] && [ ! -s '$TROOT/actions' ]"
run_hook ipk-prerm openwrt keenproxy remove > "$base/ipk-term-prerm-refuse.log" 2>&1; rc=$?
sha256sum "$TROOT/usr/bin/keenproxy" "$TROOT/etc/init.d/keenproxy" \
    "$TROOT/usr/share/keenproxy/release" "$TROOT/usr/share/keenproxy/package-owner" > "$base/ipk-term.after-refuse"
check 'IPK prerm refuses removal while retained marker has a live guard' "[ $rc != 0 ] && grep -q 'a forwarding guard remains active' '$base/ipk-term-prerm-refuse.log' && cmp -s '$base/ipk-term.before' '$base/ipk-term.after-refuse' && [ -e '$TROOT/guard4' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && [ -f '$TROOT/running' ] && [ -f '$TROOT/enabled' ] && [ ! -s '$TROOT/actions' ]"
rm -f "$TROOT/guard4"
run_hook ipk-prerm openwrt keenproxy remove > "$base/ipk-term-prerm-clean.log" 2>&1; rc=$?
check 'IPK clean recovery removal succeeds after retained guard is gone' "[ $rc = 0 ] && [ ! -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ -z \"\$(find '$TROOT/usr/share/keenproxy' -maxdepth 1 -name 'keenproxy-package.*' -print)\" ] && [ ! -e '$TROOT/running' ] && [ ! -e '$TROOT/enabled' ] && grep -Fx stop '$TROOT/actions' && grep -Fx disable '$TROOT/actions'"

new_root; make_platform openwrt; make_live openwrt v1.2.3
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled" "$TROOT/signal-parent-after-insert4"; : > "$TROOT/actions"
run_hook ipk-preinst openwrt keenproxy > "$base/ipk-interrupted-stopped.log" 2>&1 || :
rm -f "$TROOT/running" "$TROOT/routing"
sha256sum "$TROOT/usr/bin/keenproxy" "$TROOT/etc/init.d/keenproxy" \
    "$TROOT/usr/share/keenproxy/release" "$TROOT/usr/share/keenproxy/package-owner" > "$base/retry-ipk.before"
run_hook ipk-preinst openwrt keenproxy > "$base/ipk-stopped-retry-refuse.log" 2>&1; rc=$?
sha256sum "$TROOT/usr/bin/keenproxy" "$TROOT/etc/init.d/keenproxy" \
    "$TROOT/usr/share/keenproxy/release" "$TROOT/usr/share/keenproxy/package-owner" > "$base/retry-ipk.after"
check 'IPK stopped-service retry refuses retained marker with guard' "[ $rc != 0 ] && grep -q 'a forwarding guard remains active' '$base/ipk-stopped-retry-refuse.log' && cmp -s '$base/retry-ipk.before' '$base/retry-ipk.after' && [ -e '$TROOT/guard4' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ -n \"\$(find '$TROOT/usr/share/keenproxy' -maxdepth 1 -name 'keenproxy-package.*' -print)\" ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && [ ! -e '$TROOT/running' ] && [ -f '$TROOT/enabled' ] && [ ! -s '$TROOT/actions' ]"
rm -f "$TROOT/guard4"
run_hook ipk-preinst openwrt keenproxy > "$base/ipk-stopped-retry-preinst.log" 2>&1; rc=$?
check 'IPK stopped-service clean retry records stopped state after guard is gone' "[ $rc = 0 ] && grep -Fx 'stopped 0 0' '$TROOT/usr/share/keenproxy/.package-upgrade' && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ ! -e '$TROOT/guard4' ] && [ ! -e '$TROOT/running' ] && [ -f '$TROOT/enabled' ] && [ ! -s '$TROOT/actions' ]"
make_live openwrt v1.2.4
run_hook ipk-postinst openwrt keenproxy > "$base/ipk-stopped-retry-postinst.log" 2>&1; rc=$?
check 'IPK stopped-service clean retry consumes retained marker in postinst' "[ $rc = 0 ] && grep -q 'current v1.2.4' '$TROOT/usr/share/keenproxy/release' && [ ! -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ -z \"\$(find '$TROOT/usr/share/keenproxy' -maxdepth 1 -name 'keenproxy-package.*' -print)\" ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && [ ! -e '$TROOT/running' ] && [ -f '$TROOT/enabled' ] && [ ! -s '$TROOT/actions' ]"

new_root; make_platform entware
rm -f "$TROOT/opt/sbin/ip6tables"
run_hook ipk-preinst entware keenproxy > "$base/entware-fresh-preinst.log" 2>&1; rc=$?
fresh_work=$(cat "$TROOT/opt/share/keenproxy/package-install-in-progress" 2>/dev/null || :)
check 'Entware fresh preinst records normal stage without ip6tables' "[ $rc = 0 ] && [ -e '$TROOT/opt/share/keenproxy/package-install-in-progress' ] && [ ! -e '$TROOT/opt/share/keenproxy/.package-upgrade' ] && grep -Fx fresh '$fresh_work/preinst-stage'"
make_live entware v1.2.4
run_hook ipk-postinst entware keenproxy > "$base/entware-fresh-postinst.log" 2>&1; rc=$?
check 'Entware fresh direct two-invocation activation works without ip6tables' "[ $rc = 0 ] && [ ! -e '$TROOT/opt/share/keenproxy/package-install-in-progress' ] && [ -z \"\$(find '$TROOT/opt/share/keenproxy' -maxdepth 1 -name 'keenproxy-package.*' -print)\" ] && [ ! -e '$TROOT/opt/share/keenproxy/.package-upgrade' ] && grep -q 'current v1.2.4' '$TROOT/opt/share/keenproxy/release' && [ ! -e '$TROOT/opt/sbin/ip6tables' ] && [ ! -e '$TROOT/guard4' ] && [ -f '$TROOT/running' ] && grep -Fx start '$TROOT/actions'"

new_root; make_platform entware; make_live entware v1.2.3
rm -f "$TROOT/opt/sbin/ip6tables"; : > "$TROOT/actions"
run_hook ipk-preinst entware keenproxy > "$base/entware-stopped-preinst.log" 2>&1; rc=$?
stopped_work=$(cat "$TROOT/opt/share/keenproxy/package-install-in-progress" 2>/dev/null || :)
check 'Entware stopped direct preinst records stopped stage without ip6tables' "[ $rc = 0 ] && grep -Fx 'stopped 0 0' '$TROOT/opt/share/keenproxy/.package-upgrade' && grep -Fx stopped '$stopped_work/preinst-stage' && [ ! -e '$TROOT/opt/sbin/ip6tables' ] && [ ! -e '$TROOT/running' ] && [ ! -s '$TROOT/actions' ]"
run_hook ipk-postinst entware keenproxy > "$base/entware-stopped-postinst.log" 2>&1; rc=$?
check 'Entware stopped direct postinst consumes marker without ip6tables' "[ $rc = 0 ] && [ ! -e '$TROOT/opt/share/keenproxy/package-install-in-progress' ] && [ -z \"\$(find '$TROOT/opt/share/keenproxy' -maxdepth 1 -name 'keenproxy-package.*' -print)\" ] && [ ! -e '$TROOT/opt/share/keenproxy/.package-upgrade' ] && grep -q 'current v1.2.3' '$TROOT/opt/share/keenproxy/release' && [ ! -e '$TROOT/opt/sbin/ip6tables' ] && [ ! -e '$TROOT/running' ] && [ ! -s '$TROOT/actions' ]"

new_root; make_platform entware; make_live entware v1.2.3
rm -f "$TROOT/opt/sbin/ip6tables"
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled" "$TROOT/signal-parent-after-insert4"; : > "$TROOT/actions"
run_hook ipk-preinst entware keenproxy > "$base/entware-interrupted.log" 2>&1 || :
rm -f "$TROOT/running" "$TROOT/routing"
run_hook ipk-preinst entware keenproxy > "$base/entware-stopped-retry-refuse.log" 2>&1; rc=$?
check 'Entware interrupted retained guard still refuses stopped retry without ip6tables' "[ $rc != 0 ] && grep -q 'a forwarding guard remains active' '$base/entware-stopped-retry-refuse.log' && [ -e '$TROOT/opt/sbin/iptables' ] && [ -e '$TROOT/guard4' ] && [ -e '$TROOT/opt/share/keenproxy/package-install-in-progress' ] && [ ! -e '$TROOT/opt/share/keenproxy/.package-upgrade' ] && [ ! -e '$TROOT/running' ] && [ ! -s '$TROOT/actions' ]"
rm -f "$TROOT/guard4"
run_hook ipk-postinst entware keenproxy > "$base/entware-postinst-indeterminate.log" 2>&1; rc=$?
check 'Entware interrupted marker postinst fails closed without ip6tables' "[ $rc != 0 ] && grep -q 'cannot verify that the forwarding guard is absent' '$base/entware-postinst-indeterminate.log' && [ -e '$TROOT/opt/share/keenproxy/package-install-in-progress' ] && [ -n \"\$(find '$TROOT/opt/share/keenproxy' -maxdepth 1 -name 'keenproxy-package.*' -print)\" ] && [ ! -e '$TROOT/opt/share/keenproxy/.package-upgrade' ] && [ ! -e '$TROOT/running' ] && [ ! -s '$TROOT/actions' ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled" "$TROOT/signal-parent-after-insert4"; : > "$TROOT/actions"
run_hook ipk-preinst openwrt keenproxy > "$base/ipk-stopped-state-interrupted.log" 2>&1 || :
rm -f "$TROOT/running" "$TROOT/routing"
printf 'stopped 0 0\n' > "$TROOT/usr/share/keenproxy/.package-upgrade"
run_hook ipk-postinst openwrt keenproxy > "$base/ipk-stopped-state-refuse.log" 2>&1; rc=$?
check 'Interrupted stopped state without stage still refuses while guard remains' "[ $rc != 0 ] && grep -q 'a forwarding guard remains active' '$base/ipk-stopped-state-refuse.log' && [ -e '$TROOT/guard4' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && grep -Fx 'stopped 0 0' '$TROOT/usr/share/keenproxy/.package-upgrade' && [ ! -e '$TROOT/running' ] && [ ! -s '$TROOT/actions' ]"
rm -f "$TROOT/guard4"
run_hook ipk-postinst openwrt keenproxy > "$base/ipk-stopped-state-clean.log" 2>&1; rc=$?
check 'Interrupted stopped state consumes marker once guard is absent' "[ $rc = 0 ] && [ ! -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ -z \"\$(find '$TROOT/usr/share/keenproxy' -maxdepth 1 -name 'keenproxy-package.*' -print)\" ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && [ ! -e '$TROOT/running' ] && [ ! -s '$TROOT/actions' ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled" "$TROOT/signal-parent-after-insert4"; : > "$TROOT/actions"
run_hook ipk-preinst openwrt keenproxy > "$base/ipk-postinst-interrupted.log" 2>&1 || :
rm -f "$TROOT/running" "$TROOT/routing"
sha256sum "$TROOT/usr/bin/keenproxy" "$TROOT/etc/init.d/keenproxy" \
    "$TROOT/usr/share/keenproxy/release" "$TROOT/usr/share/keenproxy/package-owner" > "$base/retry-postinst.before"
run_hook ipk-postinst openwrt keenproxy > "$base/ipk-postinst-retry-refuse.log" 2>&1; rc=$?
sha256sum "$TROOT/usr/bin/keenproxy" "$TROOT/etc/init.d/keenproxy" \
    "$TROOT/usr/share/keenproxy/release" "$TROOT/usr/share/keenproxy/package-owner" > "$base/retry-postinst.after"
check 'IPK postinst retry without upgrade refuses retained marker with guard' "[ $rc != 0 ] && grep -q 'a forwarding guard remains active' '$base/ipk-postinst-retry-refuse.log' && cmp -s '$base/retry-postinst.before' '$base/retry-postinst.after' && [ -e '$TROOT/guard4' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && [ ! -e '$TROOT/running' ] && [ -f '$TROOT/enabled' ] && [ ! -s '$TROOT/actions' ]"
rm -f "$TROOT/guard4"
run_hook ipk-postinst openwrt keenproxy > "$base/ipk-postinst-retry-clean.log" 2>&1; rc=$?
check 'IPK postinst retry without upgrade consumes marker after guard is gone' "[ $rc = 0 ] && [ ! -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ -z \"\$(find '$TROOT/usr/share/keenproxy' -maxdepth 1 -name 'keenproxy-package.*' -print)\" ] && [ ! -e '$TROOT/guard4' ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && [ -f '$TROOT/running' ] && [ -f '$TROOT/enabled' ] && grep -Fx start '$TROOT/actions' && grep -Fx enable '$TROOT/actions'"

new_root; make_platform openwrt; make_live openwrt v1.2.3; : > "$TROOT/actions"
run_hook ipk-preinst openwrt keenproxy > "$base/stale-stage-preinst.log" 2>&1; rc=$?
stale_work=$(cat "$TROOT/usr/share/keenproxy/package-install-in-progress" 2>/dev/null || :)
check 'Previous stopped preinst records stopped stage' "[ $rc = 0 ] && grep -Fx stopped '$stale_work/preinst-stage' && grep -Fx 'stopped 0 0' '$TROOT/usr/share/keenproxy/.package-upgrade' && [ ! -e '$TROOT/running' ] && [ ! -s '$TROOT/actions' ]"
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled" "$TROOT/signal-parent-after-insert4"
sha256sum "$TROOT/usr/bin/keenproxy" "$TROOT/etc/init.d/keenproxy" \
    "$TROOT/usr/share/keenproxy/release" "$TROOT/usr/share/keenproxy/package-owner" > "$base/stale-stage.before"
run_hook ipk-preinst openwrt keenproxy > "$base/stale-stage-retry-term.log" 2>&1; rc=$?
check 'Retry TERM after guard insert invalidates old stopped stage' "[ $rc != 0 ] && [ -e '$TROOT/guard4' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ ! -e '$stale_work/preinst-stage' ] && grep -Fx 'stopped 0 0' '$TROOT/usr/share/keenproxy/.package-upgrade' && [ -f '$TROOT/running' ] && [ ! -s '$TROOT/actions' ]"
run_hook ipk-postinst openwrt keenproxy > "$base/stale-stage-postinst.log" 2>&1; rc=$?
sha256sum "$TROOT/usr/bin/keenproxy" "$TROOT/etc/init.d/keenproxy" \
    "$TROOT/usr/share/keenproxy/release" "$TROOT/usr/share/keenproxy/package-owner" > "$base/stale-stage.after"
check 'Postinst refuses stale stopped stage after interrupted retry' "[ $rc != 0 ] && grep -q 'a forwarding guard remains active' '$base/stale-stage-postinst.log' && grep -q 'A forwarding guard may remain active' '$base/stale-stage-postinst.log' && cmp -s '$base/stale-stage.before' '$base/stale-stage.after' && [ -e '$TROOT/guard4' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ ! -e '$stale_work/preinst-stage' ] && grep -Fx 'stopped 0 0' '$TROOT/usr/share/keenproxy/.package-upgrade' && [ -f '$TROOT/running' ] && [ ! -s '$TROOT/actions' ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3; : > "$TROOT/actions"
run_hook ipk-preinst openwrt keenproxy > "$base/stage-symlink-preinst.log" 2>&1
symlink_work=$(cat "$TROOT/usr/share/keenproxy/package-install-in-progress" 2>/dev/null || :)
mkdir -p "$base/foreign"
printf 'keep\n' > "$base/foreign/target"
rm -f "$symlink_work/preinst-stage"
ln -s "$base/foreign/target" "$symlink_work/preinst-stage"
run_hook ipk-preinst openwrt keenproxy > "$base/stage-symlink-retry.log" 2>&1; rc=$?
check 'Stage invalidation refuses symlink without deleting foreign target' "[ $rc != 0 ] && grep -q 'could not invalidate the package transaction stage' '$base/stage-symlink-retry.log' && [ -L '$symlink_work/preinst-stage' ] && [ -f '$base/foreign/target' ] && grep -qx keep '$base/foreign/target' && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ ! -e '$TROOT/guard4' ] && grep -Fx 'stopped 0 0' '$TROOT/usr/share/keenproxy/.package-upgrade' && [ ! -e '$TROOT/running' ] && [ ! -s '$TROOT/actions' ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3; : > "$TROOT/actions"
run_hook ipk-preinst openwrt keenproxy > "$base/stage-mode-preinst.log" 2>&1
mode_work=$(cat "$TROOT/usr/share/keenproxy/package-install-in-progress" 2>/dev/null || :)
chmod 660 "$mode_work/preinst-stage"
run_hook ipk-preinst openwrt keenproxy > "$base/stage-mode-retry.log" 2>&1; rc=$?
check 'Stage invalidation refuses unprotected stage file' "[ $rc != 0 ] && grep -q 'could not invalidate the package transaction stage' '$base/stage-mode-retry.log' && grep -Fx stopped '$mode_work/preinst-stage' && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ ! -e '$TROOT/guard4' ] && [ ! -e '$TROOT/running' ] && [ ! -s '$TROOT/actions' ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled" "$TROOT/flow-offloading"; : > "$TROOT/actions"
run_hook ipk-preinst openwrt keenproxy > "$base/ipk-flow-offload.log" 2>&1; rc=$?
check 'IPK preinst rejects flow offloading before guard setup' "[ $rc != 0 ] && grep -q 'disable OpenWrt flow offloading' '$base/ipk-flow-offload.log' && [ ! -e '$TROOT/guard4' ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && [ -f '$TROOT/running' ] && [ ! -s '$TROOT/actions' ]"
check 'IPK flow-offload early failure clears newly owned marker' "[ ! -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ -z \"\$(find '$TROOT/usr/share/keenproxy' -maxdepth 1 -name 'keenproxy-package.*' -print)\" ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled" "$TROOT/flow-offloading" "$TROOT/guard4"; : > "$TROOT/actions"
run_hook ipk-preinst openwrt keenproxy > "$base/ipk-flow-offload-guard.log" 2>&1; rc=$?
check 'IPK preinst retains existing guard marker when early check fails' "[ $rc != 0 ] && grep -q 'disable OpenWrt flow offloading' '$base/ipk-flow-offload-guard.log' && grep -q 'A forwarding guard may remain active' '$base/ipk-flow-offload-guard.log' && [ -e '$TROOT/guard4' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ -n \"\$(find '$TROOT/usr/share/keenproxy' -maxdepth 1 -name 'keenproxy-package.*' -print)\" ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && [ -f '$TROOT/running' ] && [ ! -s '$TROOT/actions' ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled" "$TROOT/nft-flowtable"; : > "$TROOT/actions"
run_hook ipk-preinst openwrt keenproxy > "$base/ipk-flowtable.log" 2>&1; rc=$?
check 'IPK preinst rejects live flowtable before guard setup' "[ $rc != 0 ] && grep -q 'reload the OpenWrt firewall with flow offloading disabled' '$base/ipk-flowtable.log' && [ ! -e '$TROOT/guard4' ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && [ -f '$TROOT/running' ] && [ ! -s '$TROOT/actions' ]"
check 'IPK flowtable early failure clears newly owned marker' "[ ! -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ -z \"\$(find '$TROOT/usr/share/keenproxy' -maxdepth 1 -name 'keenproxy-package.*' -print)\" ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled" "$TROOT/guard4"; : > "$TROOT/actions"
run_hook ipk-preinst openwrt keenproxy > "$base/ipk-existing-guard.log" 2>&1; rc=$?
check 'IPK preinst retains marker when an existing guard is detected' "[ $rc != 0 ] && grep -q 'existing forwarding guard must be recovered' '$base/ipk-existing-guard.log' && [ -e '$TROOT/guard4' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ -n \"\$(find '$TROOT/usr/share/keenproxy' -maxdepth 1 -name 'keenproxy-package.*' -print)\" ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && [ -f '$TROOT/running' ] && [ ! -s '$TROOT/actions' ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled" "$TROOT/reject-barrier"; : > "$TROOT/actions"
run_hook ipk-preinst openwrt keenproxy > "$base/ipk-insert-fail.log" 2>&1; rc=$?
check 'IPK preinst clears marker after confirmed-absent IPv4 insert failure' "[ $rc != 0 ] && grep -q 'could not guard IPv4 forwarding' '$base/ipk-insert-fail.log' && [ ! -e '$TROOT/guard4' ] && [ ! -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ -z \"\$(find '$TROOT/usr/share/keenproxy' -maxdepth 1 -name 'keenproxy-package.*' -print)\" ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && [ -f '$TROOT/running' ] && [ ! -s '$TROOT/actions' ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled" "$TROOT/reject-barrier" "$TROOT/partial-barrier4"; : > "$TROOT/actions"
run_hook ipk-preinst openwrt keenproxy > "$base/ipk-insert-leaves-guard.log" 2>&1; rc=$?
check 'IPK preinst retains marker when failed insert leaves a guard' "[ $rc != 0 ] && grep -q 'A forwarding guard may remain active' '$base/ipk-insert-leaves-guard.log' && [ -e '$TROOT/guard4' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && [ -f '$TROOT/running' ] && [ ! -s '$TROOT/actions' ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3
enable_ipv6_forwarding
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled" "$TROOT/reject-ipv6-barrier"; : > "$TROOT/actions"
run_hook ipk-preinst openwrt keenproxy > "$base/ipk-ipv6-insert-fail.log" 2>&1; rc=$?
check 'IPK preinst clears marker after confirmed-absent IPv6 insert failure' "[ $rc != 0 ] && grep -q 'could not guard IPv6 forwarding' '$base/ipk-ipv6-insert-fail.log' && [ ! -e '$TROOT/guard4' ] && [ ! -e '$TROOT/guard6' ] && [ ! -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ -z \"\$(find '$TROOT/usr/share/keenproxy' -maxdepth 1 -name 'keenproxy-package.*' -print)\" ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && [ -f '$TROOT/running' ] && [ ! -s '$TROOT/actions' ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3
enable_ipv6_forwarding
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled" "$TROOT/reject-ipv6-barrier" "$TROOT/partial-barrier6"; : > "$TROOT/actions"
run_hook ipk-preinst openwrt keenproxy > "$base/ipk-ipv6-insert-leaves-guard.log" 2>&1; rc=$?
check 'IPK preinst retains marker when failed IPv6 insert leaves a guard' "[ $rc != 0 ] && grep -q 'A forwarding guard may remain active' '$base/ipk-ipv6-insert-leaves-guard.log' && [ -e '$TROOT/guard6' ] && [ ! -e '$TROOT/guard4' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ -f '$TROOT/running' ] && [ ! -s '$TROOT/actions' ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3
enable_ipv6_forwarding
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled" "$TROOT/reject-barrier" "$TROOT/reject-delete"; : > "$TROOT/actions"
run_hook ipk-preinst openwrt keenproxy > "$base/ipk-partial-release.log" 2>&1; rc=$?
check 'IPK preinst retains marker when guard release fails after partial setup' "[ $rc != 0 ] && grep -q 'A forwarding guard may remain active' '$base/ipk-partial-release.log' && [ -e '$TROOT/guard6' ] && [ ! -e '$TROOT/guard4' ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && [ -f '$TROOT/running' ] && [ ! -s '$TROOT/actions' ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3; : > "$TROOT/actions"
REJECT_UPGRADE_MOVE=1 run_hook ipk-preinst openwrt keenproxy > "$base/ipk-stopped-publish.log" 2>&1; rc=$?
check 'IPK stopped upgrade records no partial state on publish failure' "[ $rc != 0 ] && grep -q 'could not record upgrade state' '$base/ipk-stopped-publish.log' && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && [ -z \"\$(find '$TROOT/usr/share/keenproxy' -maxdepth 1 -name '.package-upgrade.*' -print)\" ]"
check 'IPK stopped publish failure leaves files and service unchanged' "grep -q 'current v1.2.3' '$TROOT/usr/share/keenproxy/release' && [ ! -e '$TROOT/running' ] && [ ! -s '$TROOT/actions' ]"
check 'IPK stopped publish failure clears newly owned hook marker' "[ ! -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ -z \"\$(find '$TROOT/usr/share/keenproxy' -maxdepth 1 -name 'keenproxy-package.*' -print)\" ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled"; : > "$TROOT/actions"
REJECT_UPGRADE_MOVE=1 run_hook ipk-preinst openwrt keenproxy > "$base/ipk-running-publish.log" 2>&1; rc=$?
check 'IPK running upgrade publish failure releases guard and keeps service' "[ $rc != 0 ] && grep -q 'could not record the guarded upgrade' '$base/ipk-running-publish.log' && [ ! -e '$TROOT/guard4' ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && [ -f '$TROOT/running' ]"
check 'IPK running publish failure leaves no partial state file' "[ -z \"\$(find '$TROOT/usr/share/keenproxy' -maxdepth 1 -name '.package-upgrade.*' -print)\" ]"
check 'IPK running publish failure clears newly owned hook marker' "[ ! -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ -z \"\$(find '$TROOT/usr/share/keenproxy' -maxdepth 1 -name 'keenproxy-package.*' -print)\" ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled"; : > "$TROOT/actions"
touch "$TROOT/reject-delete"
REJECT_UPGRADE_MOVE=1 run_hook ipk-preinst openwrt keenproxy > "$base/ipk-publish-guard.log" 2>&1; rc=$?
check 'IPK publish failure preserves guard when release fails' "[ $rc != 0 ] && grep -q 'A forwarding guard may remain active' '$base/ipk-publish-guard.log' && [ -e '$TROOT/guard4' ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ] && [ -f '$TROOT/running' ]"
check 'IPK publish failure retains hook marker when release fails' "[ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ -n \"\$(find '$TROOT/usr/share/keenproxy' -maxdepth 1 -name 'keenproxy-package.*' -print)\" ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled"; : > "$TROOT/actions"
create_hook_marker "$(share_openwrt)"
REJECT_UPGRADE_MOVE=1 run_hook ipk-preinst openwrt keenproxy > "$base/ipk-publish-adopted.log" 2>&1; rc=$?
check 'IPK publish failure retains pre-existing hook marker' "[ $rc != 0 ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ -d '$MARKER_WORK' ] && [ ! -e '$TROOT/guard4' ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ]"

new_root; make_platform openwrt; make_live openwrt v1.2.3
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled"; : > "$TROOT/actions"
create_installer_marker "$(share_openwrt)" 9999
TEST_PPID=4242 REJECT_UPGRADE_MOVE=1 run_hook ipk-preinst openwrt keenproxy > "$base/ipk-publish-orphan.log" 2>&1; rc=$?
check 'IPK publish failure retains orphan marker' "[ $rc != 0 ] && [ -e '$TROOT/usr/share/keenproxy/package-install-in-progress' ] && [ -d '$MARKER_WORK' ] && [ ! -e '$TROOT/guard4' ] && [ ! -e '$TROOT/usr/share/keenproxy/.package-upgrade' ]"

new_root; make_platform entware; make_live entware v1.2.3
printf 'running\n' > "$TROOT/running"; touch "$TROOT/routing" "$TROOT/enabled"; : > "$TROOT/actions"
run_hook ipk-preinst entware keenproxy > "$base/entware-pre.log" 2>&1; rc=$?
check 'Entware preinst guards service and records state' "[ $rc = 0 ] && [ -e '$TROOT/guard4' ] && [ -e '$TROOT/opt/share/keenproxy/.package-upgrade' ] && [ ! -e '$TROOT/running' ]"
make_live entware v1.2.4
run_hook ipk-postinst entware keenproxy > "$base/entware-post.log" 2>&1; rc=$?
check 'Entware postinst activates and clears state' "[ $rc = 0 ] && grep -q 'current v1.2.4' '$TROOT/opt/share/keenproxy/release' && [ -f '$TROOT/running' ] && [ ! -e '$TROOT/guard4' ] && [ ! -e '$TROOT/opt/share/keenproxy/package-install-in-progress' ] && [ ! -e '$TROOT/opt/share/keenproxy/.package-upgrade' ]"
check 'Entware upgrade preserves preferences and raw-only' "prefs_preserved entware"

printf '\nPassed: %s Failed: %s\n' "$pass" "$fail"
if [ "$fail" != 0 ]; then
    for log in "$base"/*.log; do
        [ -f "$log" ] || continue
        printf '\n--- %s ---\n' "${log##*/}"
        cat "$log"
    done
    exit 1
fi
