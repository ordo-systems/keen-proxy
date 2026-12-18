#!/bin/sh
# Manage a verified KeenProxy release on Entware or native OpenWrt.
(
set -eu
umask 077

# Rollout switch and pinned installer digest. Ready to change only through a reviewed release step.
package_default=0
package_installer_sha256=56f5804af6225e95e6793148f205a1cc9e67b3cc4deaaa55246db8ec03bb9f0e

# Consume these markers before a restarted service can inherit them.
bootstrap_retry=${KEENPROXY_BOOTSTRAP_RETRY:-0}
unset KEENPROXY_BOOTSTRAP_RETRY
bootstrap_raw_fallback=${KEENPROXY_BOOTSTRAP_RAW_FALLBACK:-0}
unset KEENPROXY_BOOTSTRAP_RAW_FALLBACK

fail() { printf 'KeenProxy: %s\n' "$*" >&2; exit 1; }
usage() {
    if [ "$package_default" = 1 ]; then
        printf '%s\n' 'Fresh installs use signed packages by default; use --raw for the binary release.'
    fi
    printf '%s\n' 'Usage: sh -s -- [--version vX.Y.Z] [--lite] [--raw] [--require-guard] [--no-pkg-install]' \
        '       sh -s -- --version vX.Y.Z --expect-current vX.Y.Z [--expect-variant full|lite] [--lite] [--raw] [--require-guard] [--no-pkg-install]' \
        '       sh -s -- --uninstall'
}

platform=${KEENPROXY_PLATFORM:-}
if [ -z "$platform" ]; then
    entware_root=${KEENPROXY_PREFIX:-/opt}
    native_root=${KEENPROXY_PREFIX:-/}
    if [ -f "$entware_root/etc/init.d/S99keenproxy" ] &&
        [ ! -L "$entware_root/etc/init.d/S99keenproxy" ] &&
        grep -Fxq '# KeenProxy Entware service' "$entware_root/etc/init.d/S99keenproxy"; then
        platform=entware
    elif [ -f "$native_root/etc/openwrt_release" ]; then
        platform=openwrt
    else
        platform=entware
    fi
fi
case "$platform" in
    entware)
        prefix=${KEENPROXY_PREFIX:-/opt}
        binary_path=bin/keenproxy
        service_path=etc/init.d/S99keenproxy
        controller=S99keenproxy
        release_record=share/keenproxy/release
        firewall_path=sbin
        marker='# KeenProxy Entware service' ;;
    openwrt)
        prefix=${KEENPROXY_PREFIX:-/}
        binary_path=usr/bin/keenproxy
        service_path=etc/init.d/keenproxy
        controller=keenproxy.openwrt
        release_record=usr/share/keenproxy/release
        firewall_path=usr/sbin
        marker='# KeenProxy OpenWrt service' ;;
    *) fail 'unknown KEENPROXY_PLATFORM; use openwrt or entware' ;;
esac
prefix=${prefix%/}
if [ -z "$prefix" ]; then prefix=/; fi
export KEENPROXY_PREFIX="$prefix" KEENPROXY_PLATFORM="$platform"
if [ "$platform" = openwrt ]; then
    PATH="$prefix/usr/bin:$prefix/usr/sbin:$prefix/bin:$prefix/sbin:$PATH"
else
    PATH="$prefix/bin:$prefix/sbin:$PATH"
fi
export PATH
release_page=https://github.com/ordo-systems/keen-proxy/releases
releases="$release_page/download"
main_installer=https://raw.githubusercontent.com/ordo-systems/keen-proxy/main/tools/package-install.sh
version=
expected_current=
expected_variant=
variant=full
lite_requested=0
uninstall=0
require_guard=0
no_pkg_install=0
legacy_optout=0
raw=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --version) [ "$#" -ge 2 ] && [ -n "$2" ] || fail 'missing --version value'; version=$2; shift ;;
        --expect-current) [ "$#" -ge 2 ] && [ -n "$2" ] || fail 'missing --expect-current value'; expected_current=$2; shift ;;
        --expect-variant) [ "$#" -ge 2 ] || fail 'missing --expect-variant value'
            case "$2" in full|lite) expected_variant=$2 ;; *) fail 'invalid expected variant' ;; esac
            shift ;;
        --lite) variant=lite; lite_requested=1 ;;
        --raw) raw=1 ;;
        --require-guard) require_guard=1 ;;
        --no-pkg-install) no_pkg_install=1 ;;
        # Preserve the old updater/CLI input without installing a separate client.
        --without-trusttunnel) legacy_optout=1 ;;
        --uninstall) uninstall=1 ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; fail "unknown option: $1" ;;
    esac
    shift
done
if [ "$uninstall" = 1 ] && { [ -n "$version$expected_current$expected_variant" ] || [ "$variant" = lite ] ||
    [ "$legacy_optout" = 1 ] || [ "$require_guard" = 1 ] || [ "$no_pkg_install" = 1 ]; }; then
    fail '--uninstall cannot be combined with installation options'
fi
if [ -n "$expected_current" ] && [ -z "$version" ]; then
    fail '--expect-current requires an explicit --version'
fi
if [ -n "$expected_variant" ] && [ -z "$expected_current" ]; then
    fail '--expect-variant requires --expect-current'
fi
# Legacy raw panel/scripted inputs without an explicit --raw keep the raw path
# without recording a migration opt-out.
legacy_raw=0
if [ "$raw" = 0 ] && { [ -n "$expected_current" ] || [ "$no_pkg_install" = 1 ] ||
    [ "$legacy_optout" = 1 ] || [ "$require_guard" = 1 ] || [ "$bootstrap_raw_fallback" = 1 ]; }; then
    legacy_raw=1
fi

case "$prefix" in /*) ;; *) fail 'installation prefix must be absolute' ;; esac
if [ "$platform" = openwrt ]; then
    for path in etc/openwrt_release sbin/procd etc/rc.common; do
        [ ! -L "$prefix/$path" ] || fail "unsupported symlink prerequisite: $path"
    done
    [ -f "$prefix/etc/openwrt_release" ] &&
        [ -f "$prefix/sbin/procd" ] && [ -x "$prefix/sbin/procd" ] &&
        [ -f "$prefix/etc/rc.common" ] && [ -x "$prefix/etc/rc.common" ] ||
        fail 'native OpenWrt requires openwrt_release, procd and rc.common'
    grep -Fxq -e "DISTRIB_ID='OpenWrt'" -e 'DISTRIB_ID="OpenWrt"' "$prefix/etc/openwrt_release" ||
        fail 'native installation requires OpenWrt'
else
    [ -x "$prefix/etc/init.d/rc.unslung" ] || fail 'install Entware before running this script'
fi
if [ "$prefix" = /opt ] || [ "$prefix" = / ]; then
    # Some BusyBox installations expose the id applet without an id executable.
    if ! uid=$(id -u 2>/dev/null) && ! uid=$(busybox id -u 2>/dev/null); then
        fail 'cannot determine effective UID; install id or BusyBox with the id applet'
    fi
    case "$uid" in
        0) ;;
        ''|*[!0-9]*) fail 'cannot determine effective UID: invalid id output' ;;
        *) fail 'run this script as root' ;;
    esac
fi
command -v pidof >/dev/null 2>&1 || fail 'missing dependency: pidof'

elf_header() {
    if command -v hexdump >/dev/null 2>&1; then
        head -c 6 /proc/self/exe | hexdump -v -e '1/1 "%02x"'
    else
        head -c 6 /proc/self/exe | od -An -v -tx1 | tr -d '[:space:]'
    fi
}

architecture() {
    cpu=$(uname -m)
    case "$cpu" in
        aarch64|arm64)
            case "$(elf_header)" in
                7f454c4602??) echo arm64 ;;
                7f454c4601??) echo armv5 ;;
                *) fail 'cannot determine ARM userspace ELF class' ;;
            esac ;;
        armv[5-8]*|arm) echo armv5 ;;
        x86_64|amd64)
            case "$(elf_header)" in
                7f454c4602??) echo amd64; return ;;
                7f454c4601??) ;;
                *) fail 'cannot determine x86 userspace ELF class' ;;
            esac
            grep -Eq '(^|[[:space:]])sse2([[:space:]]|$)' /proc/cpuinfo ||
                fail '32-bit x86 requires SSE2'
            echo 386 ;;
        i386|i486|i586|i686)
            grep -Eq '(^|[[:space:]])sse2([[:space:]]|$)' /proc/cpuinfo ||
                fail '32-bit x86 requires SSE2'
            echo 386 ;;
        mipsel|mipsle) echo mipsle ;;
        mips|mipsbe)
            case "$(elf_header)" in
                7f454c46??01) echo mipsle ;;
                7f454c46??02) echo mipsbe ;;
                *) fail 'cannot determine MIPS ELF byte order' ;;
            esac ;;
        *) fail "unsupported CPU: $cpu" ;;
    esac
}

fetch() {
    curl --proto '=https' --proto-redir '=https' -fsSL --connect-timeout 20 \
        --max-time 240 --retry 2 "$1" -o "$2" || fail "download failed: $1"
}

checksum() {
    sum=$(sha256sum "$1") || return 1
    printf '%s\n' "${sum%% *}"
}

verify() {
    expected=$(awk -v name="$1" '$2 == name {print $1}' "$work/SHA256SUMS")
    case "$expected" in *[!0-9a-fA-F]*) fail "invalid SHA256 entry for $1" ;; esac
    [ "${#expected}" -eq 64 ] || fail "missing or invalid SHA256 entry for $1"
    [ "$(checksum "$work/$1")" = "$expected" ] || fail "SHA256 mismatch for $1"
}

# Preserve trailing newlines so foreign symlink targets cannot match our markers.
lock_target() {
    readlink -n "$1" 2>/dev/null && printf ':'
}

find_flock() {
    flock_uses_busybox=0
    if command -v flock >/dev/null 2>&1; then return 0; fi
    busybox --list 2>/dev/null | grep -Fxq flock || return 1
    flock_uses_busybox=1
}

try_flock() {
    if [ "$flock_uses_busybox" = 1 ]; then busybox flock -n "$1"; else flock -n "$1"; fi
}

# Parse GNU/BSD stat output for a path owned by the effective UID and not
# group/other writable. Terse BusyBox stat and stock POSIX ls output are
# handled separately below.
updater_lock_stat_ok() {
    updater_stat_owner=${1%% *}
    updater_stat_mode=${1#* }
    [ "$updater_stat_owner" != "$1" ] || return 1
    case "$updater_stat_owner" in ''|*[!0-9]*) return 1 ;; esac
    case "$updater_stat_mode" in ''|*[!0-7]*|?????*) return 1 ;; esac
    [ "$updater_stat_owner" = "$updater_lock_uid" ] || return 1
    [ "$((0$updater_stat_mode & 022))" -eq 0 ]
}

# Stock OpenWrt BusyBox has no stat applet. Read only the fixed leading fields
# of one POSIX ls -nd record, including the expected file type, so names with
# spaces, newlines, or injected text cannot change the metadata verdict.
updater_lock_ls_path_safe() {
    updater_ls_type=$1
    updater_ls_path=$2
    [ ! -L "$updater_ls_path" ] || return 1
    updater_ls_output=$(LC_ALL=C ls -nd "$updater_ls_path" 2>/dev/null) || return 1
    case "$updater_ls_output" in
        *'
'*) return 1 ;;
    esac
    printf '%s\n' "$updater_ls_output" | awk -v type="$updater_ls_type" -v uid="$updater_lock_uid" '
        function safe_mode(mode) {
            return (length(mode) == 10 ||
                    (length(mode) == 11 && substr(mode, 11, 1) ~ /^[.+@]$/)) &&
                substr(mode, 1, 1) == type &&
                substr(mode, 2, 9) ~ /^[-rwxstST]+$/ &&
                substr(mode, 6, 1) != "w" && substr(mode, 9, 1) != "w"
        }
        NR == 1 && NF >= 9 && $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ &&
            $4 ~ /^[0-9]+$/ && $3 == uid && safe_mode($1) { ok = 1 }
        END { if (NR == 1 && ok) exit 0; exit 1 }'
}

updater_lock_path_safe() {
    updater_lock_expected_type=$1
    updater_lock_path=$2
    [ ! -L "$updater_lock_path" ] || return 1
    case "$updater_lock_expected_type" in
        d) [ -d "$updater_lock_path" ] || return 1 ;;
        -) [ -f "$updater_lock_path" ] || return 1 ;;
        *) return 1 ;;
    esac
    if updater_stat_output=$(stat -c '%u %a' "$updater_lock_path" 2>/dev/null) &&
        updater_lock_stat_ok "$updater_stat_output"; then
        return 0
    fi
    if updater_stat_output=$(stat -f '%u %Lp' "$updater_lock_path" 2>/dev/null) &&
        updater_lock_stat_ok "$updater_stat_output"; then
        return 0
    fi
    if updater_stat_output=$(stat -t "$updater_lock_path" 2>/dev/null); then
        case "$updater_stat_output" in "$updater_lock_path "*) ;; *) return 1 ;; esac
        updater_stat_hex=$(printf '%s\n' "${updater_stat_output#"$updater_lock_path "}" | awk -v uid="$updater_lock_uid" '
            NR == 1 && NF >= 4 && $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ &&
                $3 ~ /^[48][[:xdigit:]][[:xdigit:]][[:xdigit:]]$/ && $4 == uid { print $3; ok=1 }
            END { if (NR != 1 || !ok) exit 1 }') || return 1
        [ "$((0x$updater_stat_hex & 022))" -eq 0 ] || return 1
        return 0
    fi
    updater_lock_ls_path_safe "$updater_lock_expected_type" "$updater_lock_path"
}

# Take the updater's persistent job.lock inode for implicit CLI migration
# (after network preflight, before package-install.sh) or an explicit --raw
# marker transaction (before snapshot/rollback). The descriptor stays open in
# the invoking shell or handoff subshell and is closed for installer, service
# and fallback children so none can inherit the lock.
release_updater_job_lock() {
    if [ "${updater_job_lock_held:-0}" = 1 ]; then
        exec 7<&- 2>/dev/null || :
        updater_job_lock_held=0
    fi
}

acquire_updater_job_lock() {
    if [ "$platform" = openwrt ]; then
        updater_lock_rel=usr/share/keenproxy/updates/job.lock
    else
        updater_lock_rel=var/lib/keenproxy/updates/job.lock
    fi
    updater_lock_uid=$(id -u 2>/dev/null) || updater_lock_uid=$(busybox id -u 2>/dev/null) ||
        fail 'dependency error: cannot determine effective UID for the updater job lock'
    case "$updater_lock_uid" in ''|*[!0-9]*) fail 'dependency error: cannot determine effective UID for the updater job lock' ;; esac
    if [ -d /proc/self/fd ]; then
        updater_fd7_path=/proc/self/fd/7
    elif [ -d /dev/fd ]; then
        updater_fd7_path=/dev/fd/7
    else
        fail 'dependency error: cannot verify updater job lock descriptor 7 is free; migration refused'
    fi
    if [ -e "$updater_fd7_path" ] || [ -L "$updater_fd7_path" ]; then
        fail 'updater job lock descriptor 7 is already in use; migration refused'
    fi
    find_flock || fail 'dependency error: flock is required for package migration; install flock and retry'
    updater_lock_dir_rel=${updater_lock_rel%/*}
    updater_lock_walk=$prefix
    updater_lock_remaining=$updater_lock_dir_rel
    while [ -n "$updater_lock_remaining" ]; do
        case "$updater_lock_remaining" in
            */*) updater_lock_component=${updater_lock_remaining%%/*}
                updater_lock_remaining=${updater_lock_remaining#*/} ;;
            *) updater_lock_component=$updater_lock_remaining; updater_lock_remaining= ;;
        esac
        updater_lock_walk="$updater_lock_walk/$updater_lock_component"
        if [ -e "$updater_lock_walk" ] || [ -L "$updater_lock_walk" ]; then
            [ ! -L "$updater_lock_walk" ] && [ -d "$updater_lock_walk" ] ||
                fail "unsafe updater job lock directory: $updater_lock_walk"
            updater_lock_path_safe d "$updater_lock_walk" ||
                fail "unsafe updater job lock directory: $updater_lock_walk"
        else
            mkdir "$updater_lock_walk" || fail "cannot create updater job lock directory: $updater_lock_walk"
            chmod 700 "$updater_lock_walk" || fail "cannot protect updater job lock directory: $updater_lock_walk"
        fi
    done
    updater_job_lock="$prefix/$updater_lock_rel"
    if [ -e "$updater_job_lock" ] || [ -L "$updater_job_lock" ]; then
        [ ! -L "$updater_job_lock" ] && [ -f "$updater_job_lock" ] ||
            fail "unsafe updater job lock path: $updater_job_lock"
        updater_lock_path_safe - "$updater_job_lock" ||
            fail "unsafe updater job lock path: $updater_job_lock"
    fi
    exec 7<> "$updater_job_lock" || fail "cannot open updater job lock: $updater_job_lock"
    updater_job_lock_held=1
    updater_lock_path_safe - "$updater_job_lock" ||
        fail "unsafe updater job lock path: $updater_job_lock"
    if ! try_flock 7; then
        fail 'updater job lock is busy or in use; retry after the current update or preference change completes'
    fi
}

lock_installer() {
    lock_root="$prefix/var/lock"
    lock_namespace=.keenproxy-install-v1
    marker_target="$lock_namespace/keenproxy-install.lock"
    lock_path="$lock_root/keenproxy-install.lock"
    if ! find_flock; then
        if [ "$uninstall" = 1 ]; then
            # Keep offline uninstall compatible with older installers. mkdir
            # excludes all owners, but cannot prove a newer marker is stale.
            legacy_lock=1
            mkdir -p "$lock_root"
            mkdir "$lock_path" 2>/dev/null || fail 'installer lock is in use or unrecognized'
            lock="$lock_path"
            return
        fi
        # The package manager serializes its own writes. Do not start a
        # release transaction or open its gate until flock is available.
        if [ "$platform" = openwrt ]; then install_openwrt_packages flock; else install_entware_packages flock; fi
        find_flock || fail 'flock is still unavailable after package setup'
    fi
    [ ! -L "$lock_root/$lock_namespace" ] && [ ! -L "$lock_root/$marker_target" ] ||
        fail 'unsupported installer lock path'
    mkdir -p "$lock_root/$marker_target"
    # Never unlink the inode used by flock. The link at the old mkdir path
    # keeps older installers and daemons out until this transaction is done.
    exec 9< "$lock_root/$lock_namespace"
    try_flock 9 || fail 'installer lock is in use or unavailable'
    target=$(lock_target "$lock_path" || :)
    if [ "$target" != "$marker_target:" ]; then
        # A config migration points straight at the gate. If we hold flock,
        # only an interrupted migration could have left this marker.
        if [ "$target" = "$lock_namespace:" ]; then rm -f "$lock_path"; fi
        ln -s "$marker_target" "$lock_root/" 2>/dev/null ||
            fail 'installer lock is in use or unrecognized'
    fi
    lock="$lock_path"
}

unlock_installer() {
    if [ "$legacy_lock" = 1 ]; then
        rmdir "$lock" || return 1
        lock=
        return
    fi
    rm -f "$lock" || return 1
    lock=
    exec 9<&-
}

# Retry only from preflight, before touching service state or installed files.
retry_release_bootstrap() {
    printf 'KeenProxy: %s\n' "$1" >&2
    [ "$bootstrap_retry" != 1 ] || exit 1
    # Older releases do not ship a separately checksummed bootstrap.
    awk '$2 == "bootstrap.sh" {found = 1} END {exit !found}' "$work/SHA256SUMS" || exit 1
    printf 'KeenProxy: retrying with the bootstrap from release %s\n' "$tag" >&2
    fetch "$base/bootstrap.sh" "$work/bootstrap.sh"
    verify bootstrap.sh
    # Free candidate space before the child downloads and stages its own files.
    rm -rf "$work/payload" || fail 'could not remove the first staged payload'
    if [ -n "$asset" ]; then
        rm -f "$work/$asset" || fail 'could not remove the first candidate binary'
    fi

    set -- --version "$tag"
    if [ -n "$expected_current" ]; then set -- "$@" --expect-current "$expected_current"; fi
    if [ -n "$expected_variant" ]; then set -- "$@" --expect-variant "$expected_variant"; fi
    if [ "$variant" = lite ]; then set -- "$@" --lite; fi
    if [ "$require_guard" = 1 ]; then set -- "$@" --require-guard; fi
    if [ "$no_pkg_install" = 1 ]; then set -- "$@" --no-pkg-install; fi
    if [ "$legacy_optout" = 1 ]; then set -- "$@" --without-trusttunnel; fi
    if [ "$raw" = 1 ]; then set -- "$@" --raw; fi
    # The fallback takes its own installer lock and revalidates installed state.
    unlock_installer || fail 'could not release installer lock for fallback'
    if KEENPROXY_BOOTSTRAP_RETRY=1 KEENPROXY_BOOTSTRAP_RAW_FALLBACK=1 sh -s -- "$@" 7>&- < "$work/bootstrap.sh"; then exit 0; fi
    if [ "$no_pkg_install" = 1 ]; then
        echo 'KeenProxy: managed update fallback requires a bootstrap with --no-pkg-install support; install this release manually from the LAN if the release bootstrap does not recognize it' >&2
    elif [ -n "$expected_variant" ]; then
        echo 'KeenProxy: panel fallback requires a bootstrap with --expect-variant support; retry from the LAN if the release bootstrap does not recognize it' >&2
    elif [ "$raw" = 1 ]; then
        echo 'KeenProxy: raw fallback requires a bootstrap with --raw support; retry from the LAN if the release bootstrap does not recognize it' >&2
    fi
    exit 1
}

# Only use package managers from the validated native OpenWrt root.
install_openwrt_packages() (
    if [ "$no_pkg_install" = 1 ]; then
        if [ -x "$prefix/usr/bin/apk" ] || [ -x "$prefix/sbin/apk" ]; then
            fail "missing OpenWrt package(s): $*; install manually with: apk update && apk add $*"
        elif [ -x "$prefix/bin/opkg" ]; then
            fail "missing OpenWrt package(s): $*; with option check_signature enabled in /etc/opkg.conf, run LC_ALL=C opkg update." \
                "Do not install if the update fails or reports 'Signature check failed' or 'Remove wrong Signature file', even at exit status zero." \
                "Only after a successful update without signature errors run: opkg install $*"
        else
            fail "missing OpenWrt package(s): $*; install them manually before retrying"
        fi
    fi
    if [ -x "$prefix/usr/bin/apk" ]; then
        manager="$prefix/usr/bin/apk"
        kind=apk
    elif [ -x "$prefix/sbin/apk" ]; then
        manager="$prefix/sbin/apk"
        kind=apk
    elif [ -x "$prefix/bin/opkg" ]; then
        manager="$prefix/bin/opkg"
        kind=opkg
    else
        fail "missing OpenWrt dependencies ($*); no native apk or opkg found"
    fi
    regular_opkg_conf() {
        [ ! -L "$prefix/etc" ] &&
            [ -f "$prefix/etc/opkg.conf" ] && [ ! -L "$prefix/etc/opkg.conf" ]
    }
    # Never resolve an isolated installation's manager to the host via a symlink.
    if [ "$prefix" != / ]; then
        path=${manager#"$prefix"/}
        while [ "$path" != . ]; do
            [ ! -L "$prefix/$path" ] || fail "unsupported symlink package manager path: $path"
            case "$path" in */*) path=${path%/*} ;; *) path=. ;; esac
        done
        if [ "$kind" = opkg ]; then
            regular_opkg_conf || fail 'isolated OpenWrt opkg needs its own etc/opkg.conf'
        fi
    fi
    package_command() {
        if [ "$prefix" != / ]; then
            case "$kind" in
                apk) set -- --root "$prefix" "$@" ;;
                # Offline opkg does not load the firmware's main config by default.
                opkg) set -- --offline-root "$prefix" --conf-file "$prefix/etc/opkg.conf" "$@" ;;
            esac
        fi
        "$manager" "$@"
    }
    missing=
    for package do
        if [ "$kind" = apk ]; then
            installed=$(package_command list --installed --manifest "$package") || fail 'could not query OpenWrt apk packages'
            printf '%s\n' "$installed" | grep -q "^$package " && continue
        else
            installed=$(package_command list-installed "$package") || fail 'could not query OpenWrt opkg packages'
            printf '%s\n' "$installed" | grep -q "^$package - " && continue
        fi
        missing="$missing $package"
    done
    [ -n "$missing" ] || return 0
    # Package names come only from the fixed lists below.
    set -- $missing
    if [ "$kind" = apk ]; then
        package_command update || fail 'could not refresh OpenWrt apk package indexes'
        package_command add "$@" || fail "could not install OpenWrt packages: $*"
    else
        regular_opkg_conf &&
            grep -Eq '^[[:space:]]*option[[:space:]]+check_signature([[:space:]]*(#.*)?)$' "$prefix/etc/opkg.conf" ||
            fail 'OpenWrt opkg signature checking must be enabled in /etc/opkg.conf'
        # opkg can return success when a feed fails signature verification.
        update_status=0
        update_output=$(LC_ALL=C package_command update 2>&1) || update_status=$?
        if [ -n "$update_output" ]; then printf '%s\n' "$update_output" >&2; fi
        case "$update_output" in
            *'Signature check failed'*|*'Remove wrong Signature file'*)
                fail 'could not refresh OpenWrt opkg package indexes: signature verification failed' ;;
        esac
        [ "$update_status" -eq 0 ] || fail 'could not refresh OpenWrt opkg package indexes'
        package_command install "$@" || fail "could not install OpenWrt packages: $*"
    fi
)

native_tproxy_tools_ready() {
    "$guard4" -t mangle -S >/dev/null 2>&1 &&
        "$guard4" -t mangle -j TPROXY -h 2>&1 | grep -q -- '--on-port'
}

native_redirect_tools_ready() {
    [ -x "$restore" ] || return 1
    # A refreshed iptables plan may not have run provisioning.
    if [ ! -f "$work/redirect-probe" ]; then
        cat > "$work/redirect-probe" <<'EOF' || fail 'could not stage the IPv4 REDIRECT probe'
*nat
:KEENPROXY_REDIRECT_PROBE - [0:0]
-A KEENPROXY_REDIRECT_PROBE -p udp -m udp --dport 53 -j REDIRECT --to-ports 5354
COMMIT
EOF
    fi
    if firewall_probe "$work/redirect-probe" "$restore" --noflush --test; then
        # nft-based iptables can warn about a missing kernel target but exit zero.
        case "$firewall_error" in *'Extension REDIRECT revision '*' not supported'*) return 1 ;; esac
    else
        [ "$?" -ne 2 ] || fail 'xtables lock remained busy during the IPv4 REDIRECT check; retry the update'
        if [ -n "$firewall_error" ]; then printf '%s\n' "$firewall_error" >&2; fi
        fail 'could not test the OpenWrt IPv4 REDIRECT rule'
    fi
}

native_nft_nat_module_missing() {
    "$guard4" --version | grep -q '(nf_tables)' || return 1
    kernel_release=$(uname -r) || return 1
    modules="$prefix/lib/modules/$kernel_release"
    # On OpenWrt a modular nf_tables needs its separate NAT chain module.
    # Don't assume modules are missing on kernels with built-in nftables.
    [ -f "$modules/nf_tables.ko" ] && [ ! -f "$modules/nft_chain_nat.ko" ] &&
        [ ! -d "$prefix/sys/module/nft_chain_nat" ]
}

ensure_openwrt_firewall_tools() {
    set --
    if [ ! -x "$guard4" ] || [ ! -x "$restore" ]; then
        for tool in "$guard4" "$restore"; do
            if [ -x "$tool" ] && ! "$tool" --version | grep -q '(nf_tables)'; then
                fail 'OpenWrt iptables or iptables-restore is missing for the installed backend; repair that backend manually'
            fi
        done
        set -- iptables-nft
    fi
    if [ -x "$guard4" ]; then
        verify_ipv4_nat
        if native_nft_nat_module_missing; then
            set -- "$@" kmod-nft-nat
        fi
    else
        set -- "$@" kmod-nft-nat
    fi
    if ! native_redirect_tools_ready; then
        set -- "$@" kmod-ipt-nat-extra
    fi
    if [ "$planned_firewall" = iptables-tproxy ] && ! native_tproxy_tools_ready; then
        set -- "$@" iptables-mod-tproxy
    fi
    if [ "$#" -ne 0 ]; then install_openwrt_packages "$@"; fi
}

verify_openwrt_tproxy_tools() {
    if [ "$planned_firewall" = iptables-tproxy ]; then
        native_tproxy_tools_ready || fail 'OpenWrt TPROXY tools unavailable; check the firmware and its packet-filter modules'
    fi
}

# Retry only lock contention. Reopen stdin for each try, including restore.
firewall_probe() {
    probe_input=$1
    shift
    probe_attempts=4
    while ! firewall_error=$(LC_ALL=C "$@" < "$probe_input" 2>&1 >/dev/null); do
        case "$firewall_error" in
            *'Another app is currently holding the xtables lock.'*)
                probe_attempts=$((probe_attempts - 1))
                [ "$probe_attempts" -gt 0 ] || return 2
                sleep 1
                ;;
            *) return 1 ;;
        esac
    done
}

install_entware_packages() {
    if [ "$no_pkg_install" = 1 ]; then
        fail "missing Entware package(s): $*; install manually with: opkg update && opkg install $*"
    fi
    [ -x "$prefix/bin/opkg" ] || fail "opkg is required to install $*"
    "$prefix/bin/opkg" update && "$prefix/bin/opkg" install "$@" || fail "cannot install Entware $*"
}

verify_ipv4_nat() {
    if firewall_probe /dev/null "$guard4" -t nat -S; then
        if [ -n "$firewall_error" ]; then printf '%s\n' "$firewall_error" >&2; fi
    else
        [ "$?" -ne 2 ] || fail 'xtables lock remained busy during the IPv4 NAT check; retry the update'
        if [ -n "$firewall_error" ]; then printf '%s\n' "$firewall_error" >&2; fi
        fail 'IPv4 NAT unavailable; check the firmware Netfilter component'
    fi
}

provision_iptables_tools() {
    if [ "$platform" = openwrt ]; then
        ensure_openwrt_firewall_tools
    elif [ ! -x "$prefix/sbin/iptables" ] || [ ! -x "$prefix/sbin/iptables-restore" ]; then
        install_entware_packages iptables
    fi
}

verify_iptables_tools() {
    if [ "$platform" = openwrt ]; then verify_openwrt_tproxy_tools; fi
    [ -x "$guard4" ] && [ -x "$restore" ] || fail 'iptables tools are missing'
    verify_ipv4_nat
    if [ "$platform" = openwrt ]; then
        if native_nft_nat_module_missing; then
            fail 'IPv4 nftables NAT module unavailable; check the OpenWrt kmod-nft-nat package'
        fi
        if ! native_redirect_tools_ready; then
            if [ -n "$firewall_error" ]; then printf '%s\n' "$firewall_error" >&2; fi
            fail 'IPv4 REDIRECT unavailable; check the OpenWrt kmod-ipt-nat-extra package and its kernel modules'
        fi
    fi
}

lock_service_gate() {
    [ ! -L "$state/$service_lock_namespace" ] && [ ! -L "$state/$service_marker_target" ] || return 1
    mkdir -p "$state/$service_marker_target" || return 1
    # Keep the flock inode in place, even when removing the compatibility marker.
    exec 8< "$state/$service_lock_namespace"
    try_flock 8
}

recover_current_service_lock() (
    # Do not keep the service gate held while fetching or staging the release.
    lock_service_gate || return 0
    [ "$(lock_target "$service_lock_path" || :)" = "$service_marker_target:" ] || return 0
    rm -f "$service_lock_path"
)

recover_service_lock() {
    # Older installers published their marker from the staging directory while
    # holding the installer gate. Leave their payload and backups alone.
    service_lock_target=$(lock_target "$service_lock_path" || :)
    case "$service_lock_target" in
        "$service_marker_target:") recover_current_service_lock; return ;;
        "$work_dir"/keenproxy-release.??????/"$lock_namespace"/action.lock:) ;;
        *) return 0 ;;
    esac
    staging_id=${service_lock_target#"$work_dir"/keenproxy-release.}
    staging_id=${staging_id%/"$lock_namespace"/action.lock:}
    # Shell case wildcards also match slash; mktemp uses only alphanumerics.
    case "$staging_id" in
        *[!0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz]*) return 0 ;;
    esac
    rm -f "$service_lock_path"
}

lock_service() {
    if [ "$legacy_lock" = 1 ]; then
        mkdir -p "$state"
        mkdir "$service_lock_path" 2>/dev/null || fail 'service action already in progress'
    else
        lock_service_gate || fail 'service action already in progress or lock unavailable'
        if [ "$(lock_target "$service_lock_path" || :)" != "$service_marker_target:" ]; then
            ln -s "$service_marker_target" "$state/" 2>/dev/null || fail 'service action already in progress'
        fi
    fi
    service_lock="$service_lock_path"
    if [ "$legacy_lock" = 0 ]; then rm -f "$service_lock/owner"; fi
    printf '%s\n' "$work" > "$service_lock/owner"
}

unlock_service() {
    rm -f "$service_lock/owner" || return 1
    if [ "$legacy_lock" = 1 ]; then
        rmdir "$service_lock"
    else
        rm -f "$service_lock" && exec 8<&-
    fi
}

# Each installed binary is controlled by the script installed alongside it.
service_action() (
    if [ "$platform" = openwrt ]; then
        action=$1
        if [ "$action" = check ]; then action=running; fi
        set -- "$prefix/etc/rc.common" "$service" "$action"
    else
        set -- "$service" "$1"
    fi
    # The waiting shell retains both locks if the installer dies here, but
    # the controller must not pass them on to a long-lived daemon.
    status=0
    KEENPROXY_SERVICE_LOCK_TOKEN="$work" sh "$@" 8<&- 9<&- 7<&- || status=$?
    exit "$status"
)

# Match only the installer-owned rule. FORWARD leaves access to router services
# and the replacement daemon's outbound connections available during startup.
guard_rule() {
    "$1" -w -t filter "$2" FORWARD -m comment --comment keenproxy-release-guard -j DROP
}

# Try the checksum-verified candidate first. A downgrade without this flag can
# use the installed release's snapshot. The actual guard policy still decides
# whether an update may proceed.
restore_autoload_guard() {
    [ "$platform" = entware ] || return 0
    [ -f "${config}.autoload-guard" ] && [ ! -L "${config}.autoload-guard" ] || return 0
    module_status=0
    module_output=$("$staged_binary" -autoload-update-guard -config "$config" -iptables "$guard4" 2>&1) || module_status=$?
    [ "$module_status" = 0 ] && return 0
    case "$module_status:$module_output" in
        '2:flag provided but not defined: -autoload-update-guard'*)
            if [ -x "$work/previous/$binary_path" ] &&
                "$work/previous/$binary_path" -autoload-update-guard -config "$config" -iptables "$guard4" >/dev/null 2>&1; then
                return 0
            fi ;;
    esac
    echo 'KeenProxy: warning: could not restore the saved firmware module autoload guard; continuing with the forwarding guard policy' >&2
    return 0
}

find_forwarding_guard() {
    if [ -x "$guard4" ] && guard_rule "$guard4" -C >/dev/null 2>&1; then held4=1; fi
    if [ ! -x "$guard6" ]; then
        echo 'KeenProxy: warning: ip6tables unavailable; cannot check for an existing IPv6 forwarding guard. If an old guard remains, restore ip6tables and rerun the bootstrap.' >&2
    elif guard_rule "$guard6" -C >/dev/null 2>&1; then
        held6=1
    fi
}

hold_forwarding() {
    ipv6_forwarding=0
    for control in /proc/sys/net/ipv6/conf/*/forwarding; do
        if [ -r "$control" ] && [ "$(cat "$control")" = 1 ]; then
            ipv6_forwarding=1
            break
        fi
    done
    if [ "$platform" = openwrt ]; then
        for option in flow_offloading flow_offloading_hw; do
            case "$(uci -q get "firewall.@defaults[0].$option" 2>/dev/null || :)" in
                1|on|true|yes) fail 'disable OpenWrt flow offloading and reload the firewall before updating' ;;
            esac
        done
        if nft list flowtable inet fw4 ft >/dev/null 2>&1; then
            fail 'reload the OpenWrt firewall with flow offloading disabled before updating'
        fi
    fi
    check_routing=1
    added6=0
    if [ "$ipv6_forwarding" = 1 ] && [ "$held6" = 0 ]; then
        if [ -x "$guard6" ] && guard_rule "$guard6" -I; then
            held6=1
            added6=1
        elif [ "$require_guard" = 1 ]; then
            fail 'could not block IPv6 forwarding; service left unchanged'
        else
            echo 'KeenProxy: warning: could not block IPv6 forwarding; continuing without a confirmed IPv6 guard' >&2
        fi
    fi
    if [ "$held4" = 0 ]; then
        if [ -x "$guard4" ] && guard_rule "$guard4" -I; then
            held4=1
        elif [ "$require_guard" = 1 ]; then
            # Undo only the IPv6 guard installed by this attempt.
            if [ "$added6" = 1 ]; then
                release_forwarding || fail 'could not block IPv4 forwarding or remove the new IPv6 guard; service left unchanged'
            fi
            fail 'could not block IPv4 forwarding; service left unchanged'
        else
            echo 'KeenProxy: warning: could not block IPv4 forwarding; continuing without a confirmed IPv4 guard' >&2
        fi
    fi
}

# A failed deletion does not distinguish an absent rule from an xtables error.
remove_forwarding_guard() {
    delete_status=0
    delete_error=$(LC_ALL=C guard_rule "$1" -D 2>&1) || delete_status=$?
    if [ "$delete_status" = 0 ]; then return 0; fi
    reason='could not verify that the rule is absent'
    if rules=$("$1" -w -t filter -S FORWARD); then
        if printf '%s\n' "$rules" | grep -Fxq \
            -e '-A FORWARD -m comment --comment keenproxy-release-guard -j DROP' \
            -e '-A FORWARD -m comment --comment "keenproxy-release-guard" -j DROP'; then
            reason='rule is still present'
        elif [ "$?" = 1 ] && [ "$delete_status" = 1 ]; then
            # A listing can omit unsupported matches; only recover a missing-rule error.
            case "$delete_error" in
                *'Bad rule (does a matching rule exist in that chain?).') return 0 ;;
            esac
        fi
    fi
    printf 'KeenProxy: could not release IPv%s forwarding guard: %s\n' "$2" "$reason" >&2
    if [ -n "$delete_error" ]; then printf '%s\n' "$delete_error" >&2; fi
    return 1
}

release_forwarding() {
    released4=0
    release_result=0
    if [ "$held4" = 1 ]; then
        if remove_forwarding_guard "$guard4" 4; then
            held4=0
            released4=1
        elif [ "${1:-}" = routed ]; then
            # Routing is active; release the other family independently.
            release_result=1
        else
            return 1
        fi
    fi
    if [ "$held6" = 1 ]; then
        if ! remove_forwarding_guard "$guard6" 6; then
            # A failed uninstall will restart the old service. Reblock the
            # family already released before that unprotected interval.
            if [ "${1:-}" = uninstall ] && [ "$released4" = 1 ]; then
                if guard_rule "$guard4" -I; then
                    held4=1
                else
                    echo 'KeenProxy: could not restore the IPv4 forwarding guard before uninstall rollback' >&2
                fi
            fi
            return 1
        fi
        held6=0
    fi
    return "$release_result"
}

candidate_plan() {
    # Older dry-runs can print credentials. Retain only the required legacy
    # conntrack test input; native candidates check their own batch in place.
    { "$1" -dry-run -config "$2" 2>/dev/null && printf '\n# KeenProxy validation complete\n'; } |
        awk -v file="${3:-$work/candidate-firewall}" '
            BEGIN { printf "%s", "" > file }
            $0 == "# nft -f -" { nft = 1 }
            nft { next }
            $0 == "# iptables-restore --noflush" { firewall = 1; next }
            $0 == "# jumps" { firewall = 0; jumps = 1 }
            firewall && /^(\*(nat|mangle|filter)$|:|-A |COMMIT$)/ {
                print > file
                if ($0 ~ / --ctstate DNAT /) dnat = 1
            }
            jumps && /^iptables[[:space:]].*[[:space:]]-j[[:space:]]+KEENPROXY_UDP[[:space:]]*$/ { udp = 1 }
            END {
                if ($0 != "# KeenProxy validation complete") exit 1
                if (!dnat) {
                    close(file)
                    printf "%s", "" > file
                }
                if (nft) print "nftables"
                else if (udp) print "iptables-tproxy"
                else if (jumps) print "iptables"
                else print "unknown"
            }'
}

record_previous_firewall() {
    [ "$platform" = openwrt ] || return 0
    previous_config_sha=$(checksum "$config" 2>/dev/null || :)
    previous_firewall=$(candidate_plan "$prefix/$binary_path" "$config" /dev/null) ||
        previous_firewall=unverified
}

start_release() (
    start_mode=${1:-previous}
    start_firewall=$planned_firewall
    # Rollback readiness belongs to the restored release, not to the failed
    # candidate. In particular, do not release an xtables guard based on the
    # old jumps when the restored backend is native nftables.
    if [ "$start_mode" = previous ]; then
        start_firewall=$previous_firewall
        if [ "$platform" = openwrt ] &&
            { [ "$start_firewall" = unverified ] || [ "$previous_config_sha" != "$(checksum "$config" 2>/dev/null || :)" ]; }; then
            start_firewall=$(candidate_plan "$prefix/$binary_path" "$config" /dev/null) ||
                start_firewall=unverified
        fi
    fi
    if [ "$start_firewall" = unverified ]; then require_nft_cleanup_tool || return 1; fi
    if [ "$start_firewall" != nftables ]; then cleanup_nft_table || return 1; fi
    service_action start || return 1
    if [ "$start_firewall" = unverified ]; then
        echo 'KeenProxy: previous service started, but its firewall backend could not be verified' >&2
        return 1
    fi
    if [ "$check_routing$held4$held6" = 000 ] && [ "$start_firewall" != nftables ]; then return 0; fi
    wait_for_interception "$start_mode" "$start_firewall"
)

wait_for_interception() {
    attempts=5
    while [ "$attempts" -gt 0 ]; do
        # Apply can restore routing without rewriting the startup marker.
        if [ "${1:-}" != running ] && [ -r "$state/startup-state" ]; then
            case "$(cat "$state/startup-state")" in 'management-only '*) break ;; esac
        fi
        if [ "$2" = nftables ]; then
            "$prefix/$binary_path" -verify-nft -config "$config" >/dev/null 2>&1 && return 0
        # Older controllers return at the DNS jump. The daemon restores the
        # UDP chain before attaching any jumps, and attaches its jump last.
        elif "$guard4" -w -t nat -C PREROUTING -j KEENPROXY_DNS >/dev/null 2>&1 &&
            "$guard4" -w -t nat -C PREROUTING -j KEENPROXY_TCP >/dev/null 2>&1; then
            if [ "$1" != previous ] && [ "$2" = iptables ]; then return 0; fi
            if mangle=$("$guard4" -w -t mangle -S 2>/dev/null); then
                if printf '%s\n' "$mangle" | grep -Fxq -- '-A PREROUTING -j KEENPROXY_UDP'; then
                    return 0
                fi
                if { [ "$1" = previous ] || [ "$2" = unknown ]; } &&
                    ! printf '%s\n' "$mangle" | grep -Fxq -- '-N KEENPROXY_UDP'; then
                    return 0
                fi
            fi
        fi
        attempts=$((attempts - 1))
        if [ "$attempts" -gt 0 ]; then sleep 1; fi
    done
    echo 'KeenProxy: traffic interception is not active' >&2
    if [ "$2" = nftables ]; then
        echo 'KeenProxy: run the installed binary with -verify-nft -config <settings path> for details' >&2
    fi
    return 1
}

managed_service() {
    [ -f "$service" ] && [ ! -L "$service" ] && grep -Fxq "$marker" "$service"
}

# The opt-out marker is a regular file beside release containing exactly 1 and
# a newline; any other existing form fails closed.
valid_raw_only_file() {
    [ -f "$1" ] && [ ! -L "$1" ] || return 1
    printf '1\n' | cmp -s - "$1"
}

validate_raw_only_marker() {
    raw_only_present=0
    if [ -e "$prefix/$raw_only_path" ] || [ -L "$prefix/$raw_only_path" ]; then
        valid_raw_only_file "$prefix/$raw_only_path" ||
            fail "unsafe or invalid raw-only marker: $raw_only_path"
        raw_only_present=1
    fi
}

# Detect ownership recorded in the platform package database when the marker
# file is missing. Query only: never refresh indexes or provision packages.
package_database_state() (
    query_opkg() {
        pkg=$1
        if [ "$platform" = entware ] && [ "$prefix" = /opt ]; then
            out=$("$manager" status "$pkg" 2>/dev/null) || exit 2
        elif [ "$platform" = openwrt ] && [ "$prefix" = / ]; then
            out=$("$manager" status "$pkg" 2>/dev/null) || exit 2
        elif [ "$platform" = openwrt ]; then
            [ -f "$prefix/etc/opkg.conf" ] && [ ! -L "$prefix/etc/opkg.conf" ] || exit 2
            if ! out=$("$manager" -o "$prefix" -f "$prefix/etc/opkg.conf" status "$pkg" 2>/dev/null); then
                out=$("$manager" --offline-root "$prefix" --conf-file "$prefix/etc/opkg.conf" status "$pkg" 2>/dev/null) || exit 2
            fi
        else
            set -- status "$pkg"
            if [ -f "$prefix/etc/opkg.conf" ] && [ ! -L "$prefix/etc/opkg.conf" ]; then
                set -- -f "$prefix/etc/opkg.conf" "$@"
            fi
            set -- -o "$prefix" "$@"
            out=$("$manager" "$@" 2>/dev/null) || exit 2
        fi
        printf '%s\n' "$out" | awk '$1 == "Status:" && $NF == "installed" { found=1 } END { exit !found }'
    }
    query_apk() {
        pkg=$1
        if [ "$prefix" = / ]; then
            out=$("$manager" list --installed "$pkg" 2>/dev/null) || exit 2
        else
            out=$("$manager" --root "$prefix" list --installed "$pkg" 2>/dev/null) || exit 2
        fi
        printf '%s\n' "$out" | awk -v name="$pkg" '
            index($1, name "-") == 1 && substr($1, length(name) + 2, 1) ~ /[0-9]/ { found=1 }
            END { exit !found }'
    }
    if [ "$platform" = entware ]; then
        manager="$prefix/bin/opkg"
        [ -f "$manager" ] && [ ! -L "$manager" ] && [ -x "$manager" ] || exit 1
        for pkg in keenproxy keenproxy-lite; do
            if query_opkg "$pkg"; then exit 0; fi
        done
        exit 1
    fi
    checked=0
    opkg="$prefix/bin/opkg"
    if [ -f "$opkg" ] && [ ! -L "$opkg" ] && [ -x "$opkg" ]; then
        checked=1
        manager=$opkg
        for pkg in keenproxy keenproxy-lite; do
            if query_opkg "$pkg"; then exit 0; fi
        done
    fi
    apk="$prefix/usr/bin/apk"
    if [ ! -f "$apk" ] || [ -L "$apk" ] || [ ! -x "$apk" ]; then apk="$prefix/sbin/apk"; fi
    if [ -f "$apk" ] && [ ! -L "$apk" ] && [ -x "$apk" ]; then
        checked=1
        manager=$apk
        for pkg in keenproxy keenproxy-lite; do
            if query_apk "$pkg"; then exit 0; fi
        done
    fi
    [ "$checked" = 1 ] || exit 1
    exit 1
)

validate_package_state() {
    package_managed=0
    package_name=
    for barrier_path in "$migration_barrier_path" "$package_barrier_path"; do
        if [ -e "$prefix/$barrier_path" ] || [ -L "$prefix/$barrier_path" ]; then
            fail 'package transaction in progress or interrupted; inspect its recovery directory before retrying'
        fi
    done
    if [ -e "$prefix/$package_owner_path" ] || [ -L "$prefix/$package_owner_path" ]; then
        if [ -L "$prefix/$package_owner_path" ] || [ ! -f "$prefix/$package_owner_path" ]; then
            fail 'invalid or ambiguous package-managed ownership marker; use the package manager'
        fi
        package_name=$(cat "$prefix/$package_owner_path")
        case "$package_name" in
            keenproxy|keenproxy-lite) ;;
            *) fail 'invalid or ambiguous package-managed ownership marker; use the package manager' ;;
        esac
        package_managed=1
    fi
}

refuse_package_writes() {
    validate_package_state
    if [ "$package_managed" = 1 ]; then
        fail 'package-managed installation; use the package manager'
    fi
}

# Suggest raw only for a fresh installation when the selected release also
# publishes a compatible raw binary and service. Never for network/integrity
# errors or for existing raw/package installations.
raw_hint_available() {
    [ "$fresh_install" = 1 ] || return 1
    hint_arch=$(architecture 2>/dev/null) || return 1
    hint_tag=${tag:-}
    if [ -z "$hint_tag" ]; then
        if [ -n "$version" ]; then
            hint_tag="v${version#v}"
        else
            hint_latest=$(curl --proto '=https' --proto-redir '=https' -fsSL --connect-timeout 20 \
                --max-time 30 --retry 2 "$release_page/latest" -o /dev/null -w '%{url_effective}' 2>/dev/null) || return 1
            case "$hint_latest" in
                "$release_page/tag/"*) hint_tag=${hint_latest#"$release_page/tag/"} ;;
                *) return 1 ;;
            esac
        fi
    fi
    valid_release_tag "$hint_tag" || return 1
    hint_manifest=$pkg_work/release-SHA256SUMS
    if [ ! -f "$hint_manifest" ]; then
        hint_manifest=$pkg_work/raw-hint-SHA256SUMS
        curl --proto '=https' --proto-redir '=https' -fsSL --connect-timeout 20 \
            --max-time 60 --retry 2 "$releases/$hint_tag/SHA256SUMS" -o "$hint_manifest" 2>/dev/null ||
            return 1
    fi
    [ -s "$hint_manifest" ] || return 1
    awk 'NF == 0 { next } NF != 2 || length($1) != 64 || $1 ~ /[^0-9a-fA-F]/ { exit 1 }' \
        "$hint_manifest" 2>/dev/null || return 1
    if [ "$variant" = lite ]; then hint_binary="keenproxy-lite-linux-$hint_arch"; else hint_binary="keenproxy-linux-$hint_arch"; fi
    for hint_asset in "$hint_binary" "$controller"; do
        hint_digest=$(awk -v name="$hint_asset" '$2 == name {print $1}' "$hint_manifest" | tr -d '\r')
        [ -n "$hint_digest" ] || return 1
        case "$hint_digest" in
            *'
'*|*[!0-9a-fA-F]*) return 1 ;;
        esac
        [ "${#hint_digest}" -eq 64 ] || return 1
    done
    return 0
}

package_missing() {
    if raw_hint_available; then
        printf 'KeenProxy: %s; rerun with --raw on a compatible fresh installation to use the binary release\n' "$*" >&2
    else
        printf 'KeenProxy: %s\n' "$*" >&2
    fi
    exit 1
}

prepare_package_platform() {
    if [ "$platform" = entware ]; then
        package_manager="$prefix/bin/opkg"
        { [ -f "$package_manager" ] && [ ! -L "$package_manager" ] && [ -x "$package_manager" ]; } ||
            package_missing "dependency error: missing package manager: $package_manager"
        package_kind=opkg
        package_key=keenproxy.pem
        package_signature=Packages.rsa
    else
        firmware=$(awk -F"['\"]" '$1 == "DISTRIB_RELEASE=" {print $2}' "$prefix/etc/openwrt_release")
        case "$firmware" in
            24.10|24.10.*)
                package_manager="$prefix/bin/opkg"
                { [ -f "$package_manager" ] && [ ! -L "$package_manager" ] && [ -x "$package_manager" ]; } ||
                    package_missing "dependency error: missing OpenWrt opkg package manager: $package_manager"
                package_kind=opkg
                package_key=keenproxy.pub
                package_signature=Packages.sig ;;
            25.12|25.12.*)
                package_manager="$prefix/usr/bin/apk"
                if [ ! -f "$package_manager" ] || [ -L "$package_manager" ] || [ ! -x "$package_manager" ]; then
                    package_manager="$prefix/sbin/apk"
                fi
                { [ -f "$package_manager" ] && [ ! -L "$package_manager" ] && [ -x "$package_manager" ]; } ||
                    package_missing "dependency error: missing OpenWrt apk package manager"
                package_kind=apk
                package_key=keenproxy.pem
                package_signature=Packages.sig ;;
            *) package_missing "dependency error: unsupported native OpenWrt release ${firmware:-unknown}; supported package releases are 24.10 (opkg) and 25.12 (apk)" ;;
        esac
    fi
}

package_fetch() {
    curl --proto '=https' --proto-redir '=https' -fsSL --connect-timeout 20 \
        --max-time 240 --retry 2 "$1" -o "$2" || fail "network error: download failed: $1"
}

verify_package_installer() {
    package_fetch "$main_installer" "$pkg_work/package-install.sh"
    actual_installer_sha=$(checksum "$pkg_work/package-install.sh") ||
        fail 'integrity error: cannot hash package-install.sh'
    [ "$actual_installer_sha" = "$expected_installer_sha" ] ||
        fail 'integrity error: trusted package installer SHA256 mismatch; refusing to execute'
}

# The package installer verifies the signed index and payload itself. Only the
# target manifest entries are checked here so missing and corrupt manifests are
# classified without redundant asset downloads.
verify_target_package_assets() {
    manifest=$pkg_work/release-SHA256SUMS
    [ -s "$manifest" ] || fail "integrity error: corrupt target package asset manifest for $tag"
    [ -n "$(tr -d '[:space:]' < "$manifest")" ] ||
        fail "integrity error: corrupt target package asset manifest for $tag"
    awk 'NF == 0 { next } NF != 2 || length($1) != 64 || $1 ~ /[^0-9a-fA-F]/ { exit 1 }' \
        "$manifest" 2>/dev/null ||
        fail "integrity error: corrupt target package asset manifest for $tag"
    required_assets="$package_key Packages.gz $package_signature"
    missing_assets=
    corrupt_manifest=0
    for asset in $required_assets; do
        entries=$(awk -v name="$asset" '$2 == name {print $1}' "$manifest" | tr -d '\r')
        if [ -z "$entries" ]; then missing_assets="$missing_assets $asset"; continue; fi
        case "$entries" in
            *'
'*) corrupt_manifest=1; continue ;;
        esac
        case "$entries" in *[!0-9a-fA-F]*) corrupt_manifest=1; continue ;; esac
        [ "${#entries}" -eq 64 ] || corrupt_manifest=1
    done
    [ "$corrupt_manifest" = 0 ] || fail "integrity error: corrupt target package asset manifest for $tag"
    if [ -n "$missing_assets" ]; then
        package_missing "dependency error: missing target package assets in $tag:$missing_assets"
    fi
}

handoff_package() (
    pkg_work=
    updater_job_lock_held=0
    cleanup_package_work() {
        release_updater_job_lock
        [ -z "$pkg_work" ] || rm -rf "$pkg_work" || :
    }
    trap cleanup_package_work EXIT
    trap 'exit 1' HUP INT TERM

    current_tag=
    current_variant=
    if [ "$install_mode" = package_migrate ]; then
        current_tag=$(release_field current)
        current_variant=$(release_field variant)
        valid_release_tag "$current_tag" ||
            fail 'installed release is not recorded; cannot migrate to packages'
        case "$current_variant" in
            full|lite) ;;
            *) fail 'installed variant is not recorded; cannot migrate to packages' ;;
        esac
    elif [ "$install_mode" = package_existing ]; then
        current_tag=$package_installed_tag
        current_variant=$package_installed_variant
    fi

    for tool in curl sha256sum; do
        command -v "$tool" >/dev/null 2>&1 || fail "dependency error: missing dependency: $tool"
    done
    if [ -f "$prefix/etc/ssl/certs/ca-certificates.crt" ]; then
        export CURL_CA_BUNDLE="$prefix/etc/ssl/certs/ca-certificates.crt"
    fi
    # Validate the pinned digest syntax before touching any temp or network.
    case "$package_installer_sha256" in
        UNCONFIRMED) fail 'integrity error: package installer SHA256 is unconfirmed; refusing to execute' ;;
    esac
    expected_installer_sha=$(printf '%s' "$package_installer_sha256" | tr 'A-F' 'a-f')
    case "$expected_installer_sha" in *[!0-9a-f]*) fail 'integrity error: invalid trusted package installer SHA256' ;; esac
    [ "${#expected_installer_sha}" -eq 64 ] ||
        fail 'integrity error: invalid trusted package installer SHA256'

    if [ "$platform" = openwrt ]; then package_work_dir="$prefix/usr/share/keenproxy"; else package_work_dir="$prefix/tmp"; fi
    package_work_rel=${package_work_dir#"$prefix"}
    package_work_rel=${package_work_rel#/}
    if [ -n "$package_work_rel" ]; then
        package_work_parent=$package_work_rel
        while [ -n "$package_work_parent" ] && [ "$package_work_parent" != . ]; do
            [ ! -L "$prefix/$package_work_parent" ] ||
                fail "unsupported symlink package work directory: $package_work_parent"
            case "$package_work_parent" in
                */*) package_work_parent=${package_work_parent%/*} ;;
                *) package_work_parent= ;;
            esac
        done
    fi
    package_work_dir_created=0
    if [ ! -d "$package_work_dir" ]; then
        mkdir -p "$package_work_dir" || fail 'could not create package work directory'
        package_work_dir_created=1
    fi
    pkg_work=$(mktemp -d "$package_work_dir/keenproxy-bootstrap.XXXXXX") || pkg_work=
    if [ -z "$pkg_work" ] || [ ! -d "$pkg_work" ]; then
        [ "$package_work_dir_created" = 0 ] || rmdir "$package_work_dir" 2>/dev/null || :
        fail 'could not create package work directory'
    fi

    verify_package_installer
    prepare_package_platform

    if [ -z "$version" ]; then
        latest=$(curl --proto '=https' --proto-redir '=https' -fsSL --connect-timeout 20 \
            --max-time 30 --retry 2 "$release_page/latest" -o /dev/null -w '%{url_effective}') ||
            fail 'network error: could not find the latest published release'
        case "$latest" in
            "$release_page/tag/"*) version=${latest#"$release_page/tag/"} ;;
            *) fail 'network error: unexpected latest release URL' ;;
        esac
        printf '%s\n' "$version" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' ||
            fail 'network error: latest release is not a stable version'
    fi
    tag="v${version#v}"
    valid_release_tag "$tag" || fail 'invalid release version'
    base="$releases/$tag"
    package_fetch "$base/SHA256SUMS" "$pkg_work/release-SHA256SUMS"
    verify_target_package_assets

    case "$install_mode" in
        package_migrate)
            set -- --migrate --version "$tag" --expect-current "$current_tag" --expect-variant "$current_variant" ;;
        package_existing)
            set -- --upgrade --version "$tag" --expect-current "$current_tag" --expect-variant "$current_variant" ;;
        *)
            set -- --version "$tag" ;;
    esac
    if [ "$lite_requested" = 1 ]; then set -- "$@" --lite; fi
    installer_status=0
    if [ "$install_mode" = package_migrate ]; then
        acquire_updater_job_lock
        validate_raw_only_marker
        if [ "$raw_only_present" = 1 ]; then
            fail 'raw-only opt-out was saved during migration preflight; migration refused without package or raw changes'
        fi
        validate_package_state
        if [ "$package_managed" = 1 ]; then
            fail 'package ownership changed during migration preflight; migration refused'
        fi
        sh "$pkg_work/package-install.sh" "$@" </dev/null 7>&- || installer_status=$?
    else
        sh "$pkg_work/package-install.sh" "$@" </dev/null || installer_status=$?
    fi
    exit "$installer_status"
)

valid_release_tag() {
    case "$1" in ''|*[!0-9A-Za-z.-]*) return 1 ;; esac
    printf '%s\n' "$1" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+([.-][0-9A-Za-z]+)*)?$'
}

release_field() {
    [ -f "$prefix/$release_record" ] && [ ! -L "$prefix/$release_record" ] || return 0
    awk -v field="$1" '$1 == field && NF == 2 {print $2}' "$prefix/$release_record"
}

# The installer lock protects the history read and the staged record moves with the binary.
stage_release_record() {
    previous_tag=$(release_field current)
    previous_variant=$(release_field variant)
    if [ "$previous_tag" = "$tag" ]; then
        # Panel targets are tags; switching builds of one tag is a CLI action.
        installed_variant=$previous_variant
        previous_tag=$(release_field previous)
        previous_variant=$(release_field previous_variant)
        previous_variant=${previous_variant:-$installed_variant}
    fi
    if ! valid_release_tag "$previous_tag"; then previous_tag=; fi
    mkdir -p "$work/payload/${release_record%/*}"
    printf 'current %s\nprevious %s\nvariant %s\n' "$tag" "$previous_tag" "$variant" > "$work/payload/$release_record"
    if [ -n "$previous_tag" ] && [ "$previous_variant" != "$variant" ]; then
        case "$previous_variant" in
            full|lite) printf 'previous_variant %s\n' "$previous_variant" >> "$work/payload/$release_record" ;;
        esac
    fi
}

backup_file() {
    if [ -e "$prefix/$1" ] || [ -L "$prefix/$1" ]; then
        [ -f "$prefix/$1" ] && [ ! -L "$prefix/$1" ] || fail "unsupported destination: $1"
        mkdir -p "$work/previous/${1%/*}"
        cp -p "$prefix/$1" "$work/previous/$1"
    fi
}

install_payload() {
    for path in $payload; do
        mkdir -p "$prefix/${path%/*}" || return 1
        mv -f "$work/payload/$path" "$prefix/$path" || return 1
    done
}

restore_payload() {
    for path in $payload; do
        if [ -f "$work/previous/$path" ]; then
            # Retain the original copy if a later path fails to restore.
            staged="$work/payload/$path"
            mkdir -p "${staged%/*}" && cp -p "$work/previous/$path" "$staged" &&
                mv -f "$staged" "$prefix/$path" || return 1
        else
            rm -f "$prefix/$path" || return 1
        fi
    done
}

# Quote one shell word so a copy-pasted command keeps spaces and quotes.
shell_quote() {
    printf '%s\n' "$1" | awk 'BEGIN { q = sprintf("%c", 39) } {
        gsub(q, q "\"" q "\"" q)
        printf "%s%s%s", q, $0, q
    }'
}

# The installed binary discovers the panel URL. A missing flag, empty result, or
# undiscoverable interface must not undo the install or reveal command stderr.
print_panel_access() {
    url_status=0
    url=$("$prefix/$binary_path" --url -config "$config" 2>/dev/null) || url_status=$?
    if [ "$url_status" -eq 0 ]; then
        case "$url" in
            http://?*|https://?*) ;;
            *) url_status=1 ;;
        esac
    fi
    if [ "$url_status" -eq 0 ]; then
        case "$url" in
            *[[:space:]]*) url_status=1 ;;
        esac
    fi
    if [ "$url_status" -eq 0 ]; then
        printf 'Access URL: %s\n' "$url"
    else
        printf 'KeenProxy: could not determine the panel access URL; installation kept\n' >&2
        url=
    fi
    printf 'Retrieve existing panel token: %s --key -config %s\n' \
        "$(shell_quote "$prefix/$binary_path")" \
        "$(shell_quote "$config")"
    return 0
}

restore_autostart() {
    [ "$platform" = openwrt ] && [ "$autostart_saved" = 1 ] || return 0
    if [ "$was_enabled" = 1 ]; then service_action enable; else service_action disable; fi
}

save_autostart() {
    [ "$platform" = openwrt ] || return 0
    autostart_saved=1
    if service_action enabled; then was_enabled=1; fi
}

finish() {
    result=$?
    trap - EXIT
    keep_work=0
    if [ "$replacing" = 1 ]; then
        echo 'KeenProxy: restoring the previous installation' >&2
        if [ "$platform" = openwrt ] && [ "$autostart_saved" = 0 ] && [ -f "$service" ]; then
            service_action disable || { keep_work=1; result=1; }
        fi
        # Free the download before recreating staged files for rollback.
        if [ -n "${asset:-}" ]; then rm -f "$work/$asset" || :; fi
        if { [ "$start_attempted" = 1 ] && ! service_action stop; } || ! restore_payload; then
            echo "KeenProxy: rollback failed; recovery files retained at $work" >&2
            keep_work=1
            result=1
        fi
    fi
    if [ "$keep_work" = 0 ] && [ "$result" -ne 0 ] && [ -f "$service" ]; then
        restore_autostart || { echo 'KeenProxy: could not restore service autostart state' >&2; result=1; }
    fi
    if [ "$restart_previous" = 1 ] && [ "$keep_work" = 0 ]; then
        if start_release; then
            release_forwarding routed || result=1
        else
            echo 'KeenProxy: previous service did not restore routing; check its status' >&2
        fi
    fi
    if [ "$held4$held6" != 00 ]; then
        echo 'KeenProxy: forwarding guard remains active; restore a working release from the LAN' >&2
    fi
    if [ -n "$service_lock" ]; then unlock_service || :; fi
    if [ -n "$work" ] && [ "$keep_work" = 0 ]; then rm -rf "$work"; fi
    if [ -n "$lock" ]; then unlock_installer || result=1; fi
    release_updater_job_lock
    exit "$result"
}

# The v1 marker is also used by the daemon to recognize stale owned hooks.
owned_netfilter_hook() {
    [ -f "$1" ] && [ ! -L "$1" ] && {
        IFS= read -r hook_shebang && [ "$hook_shebang" = '#!/bin/sh' ] &&
        IFS= read -r hook_marker && [ "$hook_marker" = '# keenproxy-netfilter-hook-v1' ]
    } < "$1"
}

require_nft_cleanup_tool() {
    if [ "$platform" = openwrt ] && [ ! -x "$nft" ]; then
        echo 'KeenProxy: cannot verify nftables cleanup; restore /usr/sbin/nft and retry from the LAN' >&2
        return 1
    fi
}

# A stopped or interrupted installation can leave its table behind. Never
# target a name for deletion: it could have been replaced after inspection.
cleanup_nft_table() (
    [ "$platform" = openwrt ] && [ -x "$nft" ] || return 0
    tables=$(LC_ALL=C "$nft" list tables) || return 1
    printf '%s\n' "$tables" | grep -Fxq 'table ip keenproxy' || return 0
    listing=$(LC_ALL=C "$nft" -a -t list table ip keenproxy) || return 1
    handle=$(printf '%s\n' "$listing" | awk '
        NR == 1 {
            if ($0 ~ /^table ip keenproxy \{ # handle [1-9][0-9]*$/) handle = $NF
            next
        }
        /^[[:space:]]*$/ { next }
        !body && /^\tflags (dormant|owner|persist)(, ?(dormant|owner|persist))*$/ { next }
        !body && /^\tcomment "keenproxy-managed-v1"$/ { owned = 1 }
        { body = 1 }
        END {
            if (!handle || $0 != "}") exit 1
            if (owned) print handle
        }') || return 1
    [ -n "$handle" ] || return 0
    if pidof keenproxy >/dev/null 2>&1; then
        echo 'KeenProxy: process is running; not removing the nftables table' >&2
        return 1
    fi
    "$nft" delete table ip handle "$handle"
)

uninstall_release() {
    lock_service
    require_nft_cleanup_tool || return 1
    hook=etc/ndm/netfilter.d/99-keenproxy.sh
    if [ ! -e "$service" ] && [ ! -L "$service" ] &&
        [ ! -e "$prefix/$binary_path" ] && [ ! -L "$prefix/$binary_path" ]; then
        cleanup_nft_table || fail 'could not clean up the KeenProxy nftables table'
        if owned_netfilter_hook "$prefix/$hook"; then
            if pidof keenproxy >/dev/null 2>&1; then
                fail 'unmanaged process is running; no files removed'
            fi
            rm -f "$prefix/$hook" || fail "could not remove $hook"
        fi
        if valid_raw_only_file "$prefix/$raw_only_path"; then
            rm -f "$prefix/$raw_only_path" || fail "could not remove $raw_only_path"
        fi
        echo 'KeenProxy: no managed installation found'
        return
    fi
    managed_service || fail 'unmanaged installation; no files removed'
    find_forwarding_guard
    if [ "$platform" = entware ]; then
        grep -Fq 'KEENPROXY_SERVICE_LOCK_TOKEN' "$service" || fail 'init script does not support installer locking; no files removed'
    fi
    if [ -e "$prefix/$raw_only_path" ] || [ -L "$prefix/$raw_only_path" ]; then
        payload="$payload $raw_only_path"
    fi
    for path in $payload; do backup_file "$path"; done
    save_autostart
    if service_action check; then
        record_previous_firewall
        restart_previous=1
        service_action stop || fail 'service did not stop cleanly; no files removed'
    elif pidof keenproxy >/dev/null 2>&1; then
        fail 'unmanaged process is running; no files removed'
    fi
    cleanup_nft_table || fail 'could not clean up the KeenProxy nftables table'
    # Clean shutdown normally removed the hook. Include any owned leftover in
    # the transaction so uninstall rollback also restores it.
    if owned_netfilter_hook "$prefix/$hook"; then
        backup_file "$hook"
        payload="$payload $hook"
    fi
    if [ "$platform" = openwrt ]; then service_action disable || fail 'could not disable service autostart'; fi
    replacing=1
    for path in $payload; do rm -f "$prefix/$path" || fail "could not remove $path"; done
    release_forwarding uninstall || fail 'could not release forwarding guard'
    replacing=0
    restart_previous=0
    printf 'KeenProxy uninstalled. Settings retained in %s/etc/keenproxy\n' "$prefix"
}

service="$prefix/$service_path"
config="$prefix/etc/keenproxy/config.yaml"
share_dir="${release_record%/*}"
raw_only_path="$share_dir/raw-only"
package_owner_path="$share_dir/package-owner"
migration_barrier_path="$share_dir/migration-in-progress"
package_barrier_path="$share_dir/package-install-in-progress"
payload="$binary_path $service_path $release_record"
# Reject linked ancestors too: an isolated root must never redirect writes.
for path in $payload etc/keenproxy/config.yaml; do
    parent=$path
    while [ "$parent" != . ]; do
        [ ! -L "$prefix/$parent" ] || fail "unsupported symlink destination: $parent"
        case "$parent" in */*) parent=${parent%/*} ;; *) parent=. ;; esac
    done
done

validate_raw_only_marker
validate_package_state
raw_service=0
if [ -e "$service" ] || [ -L "$service" ]; then
    managed_service || fail 'existing init script is not managed by this installer'
    raw_service=1
fi
if [ "$package_managed" = 0 ]; then
    package_db_status=0
    package_database_state || package_db_status=$?
    if [ "$package_db_status" = 0 ]; then
        fail 'package-managed installation; the package database owns KeenProxy but the ownership marker is missing; use the package manager'
    fi
    if [ "$package_db_status" != 1 ]; then
        fail 'ambiguous package-managed ownership: cannot verify the package database; raw writes are disabled'
    fi
fi
if [ "$raw_service" = 0 ] && [ "$package_managed" = 0 ]; then
    for existing_path in "$binary_path" "$release_record"; do
        if [ -e "$prefix/$existing_path" ] || [ -L "$prefix/$existing_path" ]; then
            fail 'unmanaged or ambiguous KeenProxy files are present; no files changed'
        fi
    done
fi
# Preserve an existing raw Lite variant for ordinary CLI reruns when no --lite
# was requested. Legacy worker/script argv without --raw remains authoritative:
# an omitted --lite there explicitly selects the Full target build.
if [ "$package_managed" = 0 ] && [ "$raw_service" = 1 ] && [ "$lite_requested" = 0 ] &&
    [ "$legacy_raw" = 0 ]; then
    existing_variant=$(release_field variant)
    if [ "$existing_variant" = lite ]; then variant=lite; fi
fi

install_mode=
raw_write_marker=0
fresh_install=0
if [ "$package_managed" = 1 ]; then
    if [ "$uninstall" = 1 ]; then
        fail "package-managed installation ($package_name); remove it with the targeted package manager (opkg remove $package_name or apk del $package_name); raw cleanup is disabled"
    fi
    if [ "$raw" = 1 ] || [ "$legacy_raw" = 1 ]; then
        fail 'package-managed installation; raw writes are not allowed; use the package manager'
    fi
    package_installed_tag=$(release_field current)
    package_installed_variant=$(release_field variant)
    valid_release_tag "$package_installed_tag" ||
        fail 'package-managed installation has no valid installed release record; repair the package before updating'
    case "$package_installed_variant" in
        full|lite) ;;
        *) fail 'package-managed installation has no valid installed variant record; repair the package before updating' ;;
    esac
    case "$package_name" in
        keenproxy) owner_variant=full ;;
        keenproxy-lite) owner_variant=lite ;;
    esac
    [ "$package_installed_variant" = "$owner_variant" ] ||
        fail 'package ownership marker and installed variant differ; repair the package before updating'
    if [ "$lite_requested" = 1 ] && [ "$owner_variant" != lite ]; then
        fail 'cannot switch package variants in place'
    fi
    if [ "$owner_variant" = lite ]; then variant=lite; fi
    install_mode=package_existing
elif [ "$uninstall" = 1 ]; then
    install_mode=raw
elif [ "$raw" = 1 ]; then
    install_mode=raw
    raw_write_marker=1
elif [ "$legacy_raw" = 1 ]; then
    install_mode=raw
elif [ "$raw_service" = 1 ] || [ "$raw_only_present" = 1 ]; then
    if [ "$package_default" = 1 ] && [ "$raw_only_present" = 0 ]; then
        if [ "$lite_requested" = 1 ] && [ "$(release_field variant)" != lite ]; then
            fail 'cannot switch package variants during migration; use --raw --lite to change the raw variant'
        fi
        install_mode=package_migrate
    else
        install_mode=raw
    fi
else
    if [ "$package_default" = 1 ]; then
        install_mode=package_new
        fresh_install=1
    else
        install_mode=raw
    fi
fi
if [ "$raw_write_marker" = 1 ]; then
    payload="$payload $raw_only_path"
fi
case "$install_mode" in
    package_new|package_existing|package_migrate)
        handoff_package
        exit $? ;;
esac
lock=
legacy_lock=0
work=
service_lock=
updater_job_lock_held=0
state="$prefix/var/run/keenproxy"
if [ "$prefix" = /opt ]; then state=/var/run/keenproxy; fi
service_lock_namespace=.keenproxy-action-v1
service_marker_target="$service_lock_namespace/action.lock"
service_lock_path="$state/action.lock"
replacing=0
start_attempted=0
was_running=0
restart_previous=0
autostart_saved=0
was_enabled=0
guard4="$prefix/$firewall_path/iptables"
guard6="$prefix/$firewall_path/ip6tables"
restore="$prefix/$firewall_path/iptables-restore"
nft="$prefix/$firewall_path/nft"
held4=0
held6=0
check_routing=0
planned_firewall=unknown
previous_firewall=unknown
previous_config_sha=
trap finish EXIT
trap 'exit 1' HUP INT TERM
lock_installer
refuse_package_writes
if [ "$platform" = openwrt ]; then work_dir="$prefix/usr/share/keenproxy"; else work_dir="$prefix/tmp"; fi
mkdir -p "$work_dir"
work_dir=$(cd "$work_dir" && pwd -P)
if [ "$legacy_lock" = 0 ]; then recover_service_lock; fi
work=$(mktemp -d "$work_dir/keenproxy-release.XXXXXX")
if [ "$uninstall" = 1 ]; then
    uninstall_release
    exit 0
fi
if [ -n "$expected_current" ]; then
    valid_release_tag "$expected_current" || fail 'invalid expected release version'
    [ "$(release_field current)" = "$expected_current" ] || fail 'installed release changed or is not recorded'
    if [ -n "$expected_variant" ]; then
        [ "$(release_field variant)" = "$expected_variant" ] || fail 'installed variant changed or is not recorded'
    fi
fi

for tool in curl sha256sum; do
    command -v "$tool" >/dev/null 2>&1 || fail "missing dependency: $tool"
done
if [ -f "$prefix/etc/ssl/certs/ca-certificates.crt" ]; then
    export CURL_CA_BUNDLE="$prefix/etc/ssl/certs/ca-certificates.crt"
fi
if [ -z "$version" ]; then
    latest=$(curl --proto '=https' --proto-redir '=https' -fsSL --connect-timeout 20 \
        --max-time 30 --retry 2 "$release_page/latest" -o /dev/null -w '%{url_effective}') ||
        fail 'could not find the latest published release'
    case "$latest" in
        "$release_page/tag/"*) version=${latest#"$release_page/tag/"} ;;
        *) fail 'unexpected latest release URL' ;;
    esac
    printf '%s\n' "$version" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' ||
        fail 'latest release is not a stable version'
fi
tag="v${version#v}"
valid_release_tag "$tag" || fail 'invalid release version'
base="$releases/$tag"
fetch "$base/SHA256SUMS" "$work/SHA256SUMS"
asset=
arch=$(architecture) || retry_release_bootstrap 'could not select the release architecture'
asset="keenproxy-linux-$arch"
if [ "$variant" = lite ]; then asset="keenproxy-lite-linux-$arch"; fi
names="$asset $controller"
if [ "$platform" = entware ]; then names="$names install.sh"; fi
for name in $names; do
    fetch "$base/$name" "$work/$name"
    verify "$name"
    case "$name" in
        "$asset") binary_sha=$expected ;;
        "$controller") controller_sha=$expected ;;
    esac
done
grep -Fxq "$marker" "$work/$controller" || retry_release_bootstrap 'release controller is not managed by this installer'

config_source="$config"
if [ ! -f "$config" ]; then
    if [ "$platform" = openwrt ]; then
        printf 'schema_version: 1\napi:\n  token_file: %s/etc/keenproxy/token\nlan:\n  interface: br-lan\n' "${prefix%/}" > "$work/config.yaml"
    else
        printf 'schema_version: 1\n' > "$work/config.yaml"
    fi
    config_source="$work/config.yaml"
fi
chmod 755 "$work/$asset"
verify_candidate_firewall() {
    if [ "$planned_firewall" = nftables ]; then
        [ "$platform" = openwrt ] || fail 'native nftables requires OpenWrt firewall4'
        "$staged_binary" -check-nft -config "$1" >/dev/null 2>&1 ||
            fail 'candidate nftables preflight failed; run the candidate with -check-nft -config <settings path> for details'
        return 0
    fi
    verify_iptables_tools
    [ -s "$work/candidate-firewall" ] || return 0
    firewall_probe "$work/candidate-firewall" "$prefix/$firewall_path/iptables-restore" --noflush --test && return 0
    [ "$?" -ne 2 ] || fail 'xtables lock remained busy during candidate firewall preflight; retry the update'
    fail 'candidate firewall preflight failed; check the IPv4 conntrack match and iptables-restore --test support'
}

refresh_candidate_plan() {
    # A concurrent Apply may have changed the config before the old daemon stopped.
    current_sha=$(checksum "$config") || return 1
    if [ "$current_sha" != "$config_sha" ]; then
        planned_firewall=$(candidate_plan "$staged_binary" "$config") || return 1
        config_sha=$current_sha
    fi
}

config_sha=$(checksum "$config_source") || fail 'could not read configuration for validation'
planned_firewall=$(candidate_plan "$work/$asset" "$config_source") ||
    retry_release_bootstrap 'candidate binary or configuration failed validation'

if [ -e "$service" ] || [ -L "$service" ]; then
    managed_service || fail 'existing init script is not managed by this installer'
fi

if [ "$platform" = entware ]; then
    # Historical release installers default to fetching the external client.
    sh "$work/install.sh" --prefix "$work/payload" --binary "$work/$asset" --without-trusttunnel ||
        retry_release_bootstrap 'could not stage release files'
else
    mkdir -p "$work/payload/${binary_path%/*}"
    cp "$work/$asset" "$work/payload/$binary_path"
    chmod 755 "$work/payload/$binary_path"
fi
staged_binary="$work/payload/$binary_path"
[ -f "$staged_binary" ] && [ ! -L "$staged_binary" ] && [ -x "$staged_binary" ] ||
    retry_release_bootstrap 'installer did not stage an executable binary'
[ "$(checksum "$staged_binary")" = "$binary_sha" ] || fail 'staged binary differs from the verified release'
mkdir -p "$work/payload/etc/init.d"
chmod 755 "$work/$controller"
cp -p "$work/$controller" "$work/payload/$service_path"
[ "$(checksum "$work/payload/$service_path")" = "$controller_sha" ] ||
    fail 'staged controller differs from the verified release'

if [ "$raw_write_marker" = 1 ]; then
    # Explicit --raw owns the raw-only preference transaction. Acquire before
    # any package provisioning, service lock, snapshot, or rollback so a
    # concurrent shared-lock preference save cannot be overwritten or deleted.
    acquire_updater_job_lock
    validate_raw_only_marker
fi
if [ "$planned_firewall" != nftables ]; then provision_iptables_tools; fi
lock_service
if [ "$config_source" = "$config" ]; then
    refresh_candidate_plan || fail 'configuration changed and failed candidate validation'
fi
verify_candidate_firewall "$config_source"
if [ -f "$service" ]; then save_autostart; fi
if [ -f "$service" ] && service_action check; then was_running=1; fi
if [ "$was_running" = 0 ] && pidof keenproxy >/dev/null 2>&1; then
    fail 'stop the existing unmanaged KeenProxy process before installing'
fi
stage_release_record
if [ "$raw_write_marker" = 1 ]; then
    mkdir -p "$work/payload/${raw_only_path%/*}"
    printf '1\n' > "$work/payload/$raw_only_path"
fi
changed=0
for path in $payload; do
    backup_file "$path"
    if ! cmp -s "$work/payload/$path" "$prefix/$path"; then changed=1; fi
    case "$path" in
        bin/*|usr/bin/*|etc/init.d/*) if [ ! -x "$prefix/$path" ]; then changed=1; fi ;;
    esac
done
if [ "$config_source" != "$config" ]; then
    mkdir -p "${config%/*}"
    # Avoid overwriting a configuration created while the release was downloading.
    (set -C; cat "$config_source" > "$config") || fail 'could not create initial configuration'
fi
if [ -f "$service" ]; then
    # A previous failed transaction may have deliberately left these rules in place.
    # Same-version healthy reruns stay no-ops and do not touch autoload.
    guard_needed=0
    if [ "$changed" = 1 ] || [ "$was_running" = 0 ]; then guard_needed=1; fi
    if [ "$guard_needed" = 1 ]; then restore_autoload_guard; fi
    find_forwarding_guard
    if [ "$guard_needed" = 1 ]; then hold_forwarding; fi
fi
if [ "$changed" = 1 ] && [ "$was_running" = 1 ]; then
    record_previous_firewall
    restart_previous=1
    service_action stop || fail 'previous service did not stop cleanly'
fi
validated_sha=$config_sha
refresh_candidate_plan || fail 'configuration changed and failed candidate validation'
# Apply can still race the shutdown. Recheck without running a package manager
# while the old service is stopped; failure restarts it without replacing files.
if [ "$platform" = openwrt ]; then verify_openwrt_tproxy_tools; fi
if [ "$validated_sha" != "$config_sha" ]; then verify_candidate_firewall "$config"; fi
if [ "$changed" = 1 ]; then
    replacing=1
    install_payload || fail 'could not install staged files'
    start_attempted=1
    start_release candidate || fail 'new service failed to start with routing'
    if [ "$platform" = openwrt ] && [ "$autostart_saved" = 0 ]; then
        service_action enable || fail 'could not enable service autostart'
    fi
    restart_previous=0
    replacing=0
elif [ "$was_running" = 0 ]; then
    start_release candidate || fail 'service failed to start with routing'
else
    wait_for_interception running "$planned_firewall" || fail 'running service does not have active routing'
fi
release_forwarding routed || fail 'could not release forwarding guard'
printf 'KeenProxy %s (%s) installed. Configuration: %s\n' "$tag" "$asset" "$config"
print_panel_access
)
