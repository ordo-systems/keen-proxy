#!/bin/sh
# Install an authenticated KeenProxy package or explicitly migrate a bootstrap release.
(
set -eu
umask 077
export LC_ALL=C
unset KEENPROXY_PACKAGE_MIGRATION KEENPROXY_SERVICE_LOCK_TOKEN
# A panel worker retains its own job lock; do not pass it to package hooks.
exec 3<&-

fail() { printf 'KeenProxy: %s\n' "$*" >&2; exit 1; }
usage() {
    printf '%s\n' 'Usage: sh -s -- [--version vX.Y.Z] [--lite]' \
        '       sh -s -- --migrate --version vX.Y.Z --expect-current vX.Y.Z --expect-variant full|lite [--lite]'
}
valid_tag() {
    case "$1" in ''|*[!v0-9.]*) return 1 ;; esac
    printf '%s\n' "$1" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$'
}
exists() { [ -e "$1" ] || [ -L "$1" ]; }
regular() { [ -f "$1" ] && [ ! -L "$1" ]; }
release_field() { awk -v field="$1" '$1 == field && NF == 2 {print $2}' "$2"; }
required() { command -v "$1" >/dev/null 2>&1 || fail "missing dependency: $1"; }

tag=
expected_tag=
expected_variant=
variant=full
migrate=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --version|--expect-current) [ "$#" -ge 2 ] && valid_tag "$2" || fail "invalid value for $1"
            if [ "$1" = --version ]; then tag=$2; else expected_tag=$2; fi
            shift ;;
        --expect-variant) [ "$#" -ge 2 ] || fail 'missing --expect-variant'
            case "$2" in full|lite) expected_variant=$2 ;; *) fail 'invalid expected variant' ;; esac
            shift ;;
        --migrate) migrate=1 ;;
        --lite) variant=lite ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; fail "unknown option: $1" ;;
    esac
    shift
done
if [ "$migrate" = 1 ]; then
    [ -n "$tag" ] && [ -n "$expected_tag" ] && [ -n "$expected_variant" ] ||
        fail 'migration requires --version, --expect-current and --expect-variant'
    if [ "$expected_variant" = lite ]; then variant=lite; fi
else
    [ -z "$expected_tag$expected_variant" ] || fail 'expected state requires --migrate'
fi

platform=${KEENPROXY_PLATFORM:-}
if [ -z "$platform" ]; then
    if [ -x "${KEENPROXY_PREFIX:-/opt}/etc/init.d/rc.unslung" ]; then platform=entware
    elif [ -f "${KEENPROXY_PREFIX:-/}/etc/openwrt_release" ]; then platform=openwrt
    else fail 'install Entware or use native OpenWrt 24.10/25.12'
    fi
fi
case "$platform" in
    entware)
        prefix=${KEENPROXY_PREFIX:-/opt}
        binary_path=bin/keenproxy
        service_path=etc/init.d/S99keenproxy
        share_path=share/keenproxy
        marker='# KeenProxy Entware service'
        firewall_path=sbin ;;
    openwrt)
        prefix=${KEENPROXY_PREFIX:-/}
        binary_path=usr/bin/keenproxy
        service_path=etc/init.d/keenproxy
        share_path=usr/share/keenproxy
        marker='# KeenProxy OpenWrt service'
        firewall_path=usr/sbin ;;
    *) fail 'unknown KEENPROXY_PLATFORM; use openwrt or entware' ;;
esac
case "$prefix" in /*) ;; *) fail 'installation prefix must be absolute' ;; esac
while [ "${prefix#//}" != "$prefix" ]; do prefix=${prefix#/}; done
root=$prefix
while [ "${root%/}" != "$root" ]; do root=${root%/}; done
[ -d "$prefix" ] || fail 'installation prefix does not exist'
if [ "$root" = /opt ] || [ -z "$root" ]; then
    uid=$(id -u 2>/dev/null || busybox id -u 2>/dev/null) || fail 'cannot determine effective UID'
    [ "$uid" = 0 ] || fail 'run this script as root'
fi
export KEENPROXY_PREFIX="${root:-/}" KEENPROXY_PLATFORM="$platform"
if [ "$platform" = entware ]; then PATH="$root/bin:$root/sbin:$PATH"
else PATH="$root/usr/bin:$root/usr/sbin:$root/bin:$root/sbin:$PATH"
fi
export PATH

# These are write destinations; a linked component must not redirect the transaction.
safe_path() {
    p=$1
    while [ "$p" != . ]; do
        [ ! -L "$root/$p" ] || return 1
        case "$p" in */*) p=${p%/*} ;; *) p=. ;; esac
    done
}
paths="$binary_path $service_path $share_path/release"
for path in $paths "$share_path/package-owner" "$share_path/migration-in-progress" \
    "$share_path/package-install-in-progress" etc/keenproxy/config.yaml; do
    safe_path "$path" || fail "unsupported symlink destination: $path"
    if exists "$root/$path"; then regular "$root/$path" || fail "not a regular file: $path"; fi
done
binary="$root/$binary_path"
service="$root/$service_path"
record="$root/$share_path/release"
owner="$root/$share_path/package-owner"
migration="$root/$share_path/migration-in-progress"
fresh_barrier="$root/$share_path/package-install-in-progress"
config="$root/etc/keenproxy/config.yaml"
state="$root/var/run/keenproxy"
if [ "$platform:$root" = entware:/opt ]; then state=/var/run/keenproxy; fi
installer_lock="$root/var/lock/keenproxy-install.lock"
action_lock="$state/action.lock"
guard4="$root/$firewall_path/iptables"
guard6="$root/$firewall_path/ip6tables"

kind=opkg
keyname=keenproxy.pem
release_page=https://github.com/ordo-systems/keen-proxy/releases
if [ "$platform" = entware ]; then
    [ -x "$root/etc/init.d/rc.unslung" ] || fail 'install Entware first'
    manager="$root/bin/opkg"
    command -v openssl >/dev/null 2>&1 ||
        fail 'install a trusted openssl (Entware openssl-util) before retrying'
else
    for path in etc/openwrt_release etc/rc.common sbin/procd; do
        safe_path "$path" && regular "$root/$path" || fail "invalid OpenWrt prerequisite: $path"
    done
    grep -Fxq -e "DISTRIB_ID='OpenWrt'" -e 'DISTRIB_ID="OpenWrt"' "$root/etc/openwrt_release" ||
        fail 'native installation requires OpenWrt'
    firmware=$(awk -F"['\"]" '$1 == "DISTRIB_RELEASE=" {print $2}' "$root/etc/openwrt_release")
    case "$firmware" in
        24.10|24.10.*)
            manager="$root/bin/opkg"
            keyname=keenproxy.pub
            required usign
            regular "$root/etc/opkg.conf" &&
                grep -Eq '^[[:space:]]*option[[:space:]]+check_signature([[:space:]]*(#.*)?)$' "$root/etc/opkg.conf" ||
                fail 'OpenWrt opkg signature checking must be enabled in /etc/opkg.conf'
            ;;
        25.12|25.12.*)
            kind=apk
            manager="$root/usr/bin/apk"
            if [ ! -x "$manager" ]; then manager="$root/sbin/apk"; fi
            ;;
        *) fail 'supported native releases are OpenWrt 24.10 (opkg) and 25.12 (apk)' ;;
    esac
fi
regular "$manager" && [ -x "$manager" ] || fail "missing package manager: $manager"
if [ "$platform" = openwrt ] && [ -n "$root" ]; then
    safe_path "${manager#"$root"/}" || fail 'unsafe native package manager path'
    if [ "$kind" = opkg ]; then
        safe_path etc/opkg.conf && safe_path etc/opkg && safe_path etc/opkg/keys ||
            fail 'unsafe native opkg configuration path'
    else
        for path in etc/apk/repositories etc/apk/repositories.d etc/apk/keys; do
            safe_path "$path" || fail 'unsafe native APK configuration path'
        done
    fi
fi

package_command() (
    # The waiting installer owns the legacy-compatible lock directories.
    # Close stdin so a nested script cannot read the rest of a pipe install.
    if [ "$kind" = apk ] && [ -n "$root" ]; then set -- --root "$root" "$@"; fi
    if [ "$kind" = opkg ] && [ -n "$root" ] && [ "$platform:$root" != entware:/opt ]; then
        if regular "$root/etc/opkg.conf"; then set -- -f "$root/etc/opkg.conf" "$@"; fi
        set -- -o "$root" "$@"
    fi
    exec "$manager" "$@" </dev/null
)

# Query the manager, not just live files: APK can register a failed activation.
db_version() {
    if [ "$kind" = apk ]; then
        db=$(package_command list --installed "$1") || return 1
        printf '%s\n' "$db" | awk -v name="$1" '$1 ~ ("^" name "-[0-9]") {print substr($1, length(name)+2)}'
    else
        db=$(package_command status "$1") || return 1
        printf '%s\n' "$db" | awk '$1 == "Version:" && NF == 2 {print $2}'
    fi
}

# Verify installed native packages rather than treating a successful add as proof.
native_package_installed() {
    if [ "$kind" = apk ]; then
        installed=$(package_command list --installed "$1") || fail 'could not query OpenWrt APK packages'
    else
        installed=$(package_command list-installed "$1") || fail 'could not query OpenWrt opkg packages'
    fi
    match=$(printf '%s\n' "$installed" | awk -v package="$1" -v kind="$kind" '
        kind == "opkg" && $1 == package && $2 == "-" { print "installed"; exit }
        kind == "apk" && index($1, package "-") == 1 && substr($1, length(package)+2, 1) ~ /[0-9]/ {
            print "installed"; exit
        }') || fail "could not parse OpenWrt $kind installed packages"
    [ "$match" = installed ]
}

# Local archives depend on virtual iptables/ip6tables. Check the installed
# providers without asking the resolver to replace working tools.
native_firewall_providers() {
    if [ "$kind" = apk ]; then
        package_command info -e iptables >/dev/null 2>&1 && package_command info -e ip6tables >/dev/null 2>&1
    else
        statuses=$(package_command status) || fail 'could not query OpenWrt opkg package providers'
        printf '%s\n' "$statuses" | awk '
            BEGIN { RS=""; FS="\n" }
            {
                installed=v4=v6=0
                for (i=1; i<=NF; i++) {
                    if ($i ~ /^Status: .* installed$/) installed=1
                    if ($i ~ /^(Package|Provides): /) {
                        n=split($i, words, /[[:space:],]+/)
                        for (j=2; j<=n; j++) {
                            if (words[j] == "iptables") v4=1
                            if (words[j] == "ip6tables") v6=1
                        }
                    }
                }
                if (installed && v4) ipv4=1
                if (installed && v6) ipv6=1
            } END { exit !(ipv4 && ipv6) }'
    fi
}

# Alternatives can be symlinks, but in an isolated installation they must
# resolve inside the native root, not to the host firewall or stat.
native_tool() {
    [ -f "$1" ] && [ -x "$1" ] || return 1
    [ -n "$native_root" ] || return 0
    target=$(readlink -f "$1") || return 1
    case "$target" in "$native_root/"*) return 0 ;; *) return 1 ;; esac
}

native_backend() (
    native_tool "$1" && version=$("$1" --version 2>/dev/null) ||
        fail "cannot identify the OpenWrt firewall backend for ${1##*/}; repair it before retrying"
    case "$version" in
        *' (nf_tables)') backend=nft; version=${version% *} ;;
        *' (legacy)') backend=legacy; version=${version% *} ;;
        *) backend=legacy ;;
    esac
    case "$version" in
        "${1##*/} v"[0-9]*) case "${version##* v}" in *[!0-9.]*) exit 1 ;; esac ;;
        *) exit 1 ;;
    esac
    printf '%s\n' "$backend"
)

ensure_openwrt_prerequisites() (
    native_root=
    if [ -n "$root" ]; then native_root=$(cd -P "$root" && pwd -P) || fail 'cannot resolve the native root'; fi
    restore="$root/$firewall_path/iptables-restore"
    ipv4=missing
    if exists "$guard4" || exists "$restore"; then
        ipv4=$(native_backend "$guard4") && restore_backend=$(native_backend "$restore") &&
            [ "$ipv4" = "$restore_backend" ] ||
            fail 'OpenWrt iptables and iptables-restore backends are missing or inconsistent; repair them manually'
    fi
    ipv6=missing
    if exists "$guard6"; then
        ipv6=$(native_backend "$guard6") ||
            fail 'cannot verify the OpenWrt ip6tables backend; repair it manually'
    fi
    case "$ipv4:$ipv6" in
        legacy:legacy|nft:nft|missing:missing|nft:missing|missing:nft) ;;
        *) fail 'OpenWrt IPv4 and IPv6 firewall backends are missing or inconsistent; repair them manually' ;;
    esac

    set -- coreutils-stat kmod-ipt-nat-extra kmod-nft-nat
    [ "$ipv4" != missing ] || set -- "$@" iptables-nft
    [ "$ipv6" != missing ] || set -- "$@" ip6tables-nft
    missing=
    for dependency do
        if ! native_package_installed "$dependency"; then missing="$missing $dependency"; fi
    done
    if [ -n "$missing" ]; then
        refresh_status=0
        refresh_output=$(package_command update 2>&1) || refresh_status=$?
        [ -z "$refresh_output" ] || printf '%s\n' "$refresh_output" >&2
        if [ "$kind" = opkg ]; then
            case "$refresh_output" in
                *'Signature check failed'*|*'Remove wrong Signature file'*)
                    fail 'could not refresh OpenWrt opkg package indexes: signature verification failed' ;;
            esac
        fi
        [ "$refresh_status" = 0 ] || fail "could not refresh OpenWrt $kind package indexes"
        # All names in this list are literal dependencies selected above.
        if [ "$kind" = apk ]; then
            package_command add $missing || fail "could not install OpenWrt packages:$missing"
        else
            package_command install $missing || fail "could not install OpenWrt packages:$missing"
        fi
        for dependency do
            native_package_installed "$dependency" || fail "OpenWrt prerequisite not installed: $dependency"
        done
    fi

    native_firewall_providers || fail 'OpenWrt package database lacks an installed iptables or ip6tables provider'
    expected_backend=nft
    if [ "$ipv4" = legacy ]; then expected_backend=legacy; fi
    for tool in "$guard4" "$restore" "$guard6"; do
        [ "$(native_backend "$tool")" = "$expected_backend" ] ||
            fail 'OpenWrt firewall backend is missing or changed; repair it manually'
    done
    stat_tool="$root/usr/bin/stat"
    [ -x "$stat_tool" ] || stat_tool="$root/bin/stat"
    native_tool "$stat_tool" && stat_info=$("$stat_tool" -c '%u %a' "$work" 2>/dev/null) &&
        printf '%s\n' "$stat_info" | grep -Eq '^[0-9]+ [0-7]{1,4}$' ||
        fail 'OpenWrt coreutils-stat did not provide a usable stat command'
    "$guard4" -w -t nat -S >/dev/null 2>&1 &&
        printf '*nat\nCOMMIT\n' | "$restore" --noflush --test >/dev/null 2>&1 ||
        fail 'OpenWrt iptables NAT or restore probe failed; check the current backend and firewall modules'
)

# opkg status can omit a failed install that info still exposes as preferred.
reject_opkg_variant_conflict() (
    if [ "$package" = keenproxy ]; then opposite=keenproxy-lite; else opposite=keenproxy; fi
    info=$(package_command info "$opposite") || fail "cannot query opkg info for $opposite"
    conflict=$(printf '%s\n' "$info" | awk -v name="$opposite" -v requested="$package" '
        BEGIN { RS=""; FS="\n" }
        {
            exact=stale=conflict=0
            for (i=1; i<=NF; i++) {
                if ($i == "Package: " name) exact=1
                if ($i == "Status: install prefer,user not-installed") stale=1
                if ($i ~ /^Conflicts: /) {
                    n=split($i, words, /[[:space:],]+/)
                    for (j=2; j<=n; j++) if (words[j] == requested) conflict=1
                }
            }
            if (exact && stale && conflict) found=1
        } END { if (found) print "conflict"; else print "clear" }') ||
        fail "cannot parse opkg info for $opposite"
    case "$conflict" in
        clear) ;;
        conflict)
            fail "opkg has a stale conflicting $opposite record; inspect 'opkg info $opposite' and repair the package state before retrying" ;;
        *) fail "cannot parse opkg info for $opposite" ;;
    esac
)

fetch() {
    curl --proto '=https' --proto-redir '=https' -fsSL --connect-timeout 20 \
        --max-time 240 --retry 2 "$1" -o "$2" || fail "download failed: $1"
}
checksum() {
    sum=$(sha256sum "$1") || return 1
    printf '%s\n' "${sum%% *}"
}
verify_digest() {
    case "$2" in *[!0-9a-f]*) fail "invalid SHA-256 entry for ${1##*/}" ;; esac
    [ "${#2}" = 64 ] && [ "$(checksum "$1")" = "$2" ] || fail "SHA-256 mismatch for ${1##*/}"
}

service_action() (
    if [ "$platform" = openwrt ]; then
        action=$1
        if [ "$action" = check ]; then action=running; fi
        set -- "$root/etc/rc.common" "$service" "$action"
    else
        set -- "$service" "$1"
    fi
    KEENPROXY_SERVICE_LOCK_TOKEN="$work" sh "$@" </dev/null
)

# Use the bootstrap's forwarding barrier while neither release is routing.
guard_rule() { "$1" -w -t filter "$2" FORWARD -m comment --comment keenproxy-release-guard -j DROP; }
hold_forwarding() {
    [ -x "$guard4" ] || fail 'iptables is required to guard migration'
    if [ "$platform" = openwrt ]; then
        required uci
        required nft
        for option in flow_offloading flow_offloading_hw; do
            case "$(uci -q get "firewall.@defaults[0].$option" 2>/dev/null || :)" in
                1|on|true|yes) fail 'disable OpenWrt flow offloading before migrating' ;;
            esac
        done
        if nft list flowtable inet fw4 ft >/dev/null 2>&1; then
            fail 'reload the OpenWrt firewall with flow offloading disabled before migrating'
        fi
    fi
    if guard_rule "$guard4" -C >/dev/null 2>&1; then
        fail 'existing IPv4 forwarding guard; recover the previous update before migrating'
    fi
    if [ -x "$guard6" ] && guard_rule "$guard6" -C >/dev/null 2>&1; then
        fail 'existing IPv6 forwarding guard; recover the previous update before migrating'
    fi
    guard_rule "$guard4" -I || fail 'could not guard IPv4 forwarding; service left unchanged'
    held4=1
    for control in /proc/sys/net/ipv6/conf/*/forwarding; do
        if [ -r "$control" ] && [ "$(cat "$control")" = 1 ]; then
            guard_rule "$guard6" -I || fail 'could not guard IPv6 forwarding; service left unchanged'
            held6=1
            break
        fi
    done
}
release_forwarding() {
    if [ "$held4" = 1 ]; then guard_rule "$guard4" -D || return 1; held4=0; fi
    if [ "$held6" = 1 ]; then guard_rule "$guard6" -D || return 1; held6=0; fi
}
routing_ready() {
    remaining=5
    while [ "$remaining" -gt 0 ]; do
        if regular "$state/startup-state"; then
            case "$(cat "$state/startup-state")" in 'management-only '*) return 1 ;; esac
        fi
        # Native interception is owned by the installed daemon, not xtables.
        if [ "$1" = nftables ]; then
            [ "$platform" = openwrt ] || return 1
            "$binary" -verify-nft -config "$config" >/dev/null 2>&1 && return 0
        elif "$guard4" -w -t nat -C PREROUTING -j KEENPROXY_DNS >/dev/null 2>&1 &&
            "$guard4" -w -t nat -C PREROUTING -j KEENPROXY_TCP >/dev/null 2>&1; then
            [ "$1" != iptables ] || return 0 # REDIRECT does not need the mangle table.
            if rules=$("$guard4" -w -t mangle -S 2>/dev/null); then
                if printf '%s\n' "$rules" | grep -Fxq -- '-A PREROUTING -j KEENPROXY_UDP'; then
                    return 0
                fi
                # Only older dry-runs without a plan may infer UDP from the chain.
                if [ "$1" = unknown ] && ! printf '%s\n' "$rules" | grep -Fxq -- '-N KEENPROXY_UDP'; then
                    return 0
                fi
            fi
        fi
        remaining=$((remaining - 1))
        [ "$remaining" = 0 ] || sleep 1
    done
    return 1
}
lifecycle_guard_clear() {
    [ -x "$guard4" ] || return 2
    for tool in "$guard4" "$guard6"; do
        [ -x "$tool" ] || continue
        rules=$("$tool" -w -t filter -S FORWARD) || return 2
        if printf '%s\n' "$rules" | grep -Fxq \
            -e '-A FORWARD -m comment --comment keenproxy-release-guard -j DROP' \
            -e '-A FORWARD -m comment --comment "keenproxy-release-guard" -j DROP'; then
            return 1
        fi
    done
}
check_lifecycle_guard() {
    guard_status=0
    lifecycle_guard_clear || guard_status=$?
    case "$guard_status" in
        0) return 0 ;;
        1) fail 'package forwarding guard remains active; recover the service from the LAN' ;;
        *) fail 'cannot verify the package forwarding guard' ;;
    esac
}

# Keep only the routing decision from the dry-run, never configuration output.
config_plan() {
    { "$1" -dry-run -config "$2" 2>/dev/null && printf '\n# KeenProxy validation complete\n'; } |
        awk '
            $0 == "# nft -f -" { nft=1 }
            nft { next }
            $0 == "# jumps" { jumps=1; next }
            jumps && /^iptables[[:space:]].*[[:space:]]-j[[:space:]]+KEENPROXY_UDP[[:space:]]*$/ { udp=1 }
            END {
                if ($0 != "# KeenProxy validation complete") exit 1
                if (nft) print "nftables"
                else if (udp) print "iptables-tproxy"
                else if (jumps) print "iptables"
                else print "unknown"
            }'
}

# Evidence for the package-manager failure case. Do not repair or overwrite
# files when opkg changed state; just permit retry if the original remains intact.
snapshot_upgrade() (
    if service_action check; then echo running
    elif pidof keenproxy >/dev/null 2>&1; then return 1
    else echo stopped
    fi
    lifecycle_guard_clear || return 1
    status_text=$(package_command status "$package") || return 1
    [ "$(printf '%s\n' "$status_text" | awk '$1 == "Version:" && NF == 2 {print $2}')" = "$active_version" ] &&
        printf '%s\n' "$status_text" | grep -Eq '^Status: .+ installed$' || return 1
    printf '%s\n' "$status_text"
    [ -x "$binary" ] && [ -x "$service" ] || return 1
    for path in $paths "$share_path/package-owner"; do
        safe_path "$path" && regular "$root/$path" || return 1
        hash=$(checksum "$root/$path") || return 1
        printf '%s %s\n' "$path" "$hash"
    done
    for file in "$config" "$state/startup-state"; do
        if exists "$file"; then
            regular "$file" || return 1
            hash=$(checksum "$file") || return 1
        else hash=absent
        fi
        printf '%s %s\n' "$file" "$hash"
    done
)

upgrade_unchanged() {
    snapshot_upgrade > "$work/upgrade.after" &&
        cmp -s "$work/upgrade.before" "$work/upgrade.after" || return 1
    if [ "$was_running" = 1 ]; then
        old_firewall=$(config_plan "$binary" "$config") && routing_ready "$old_firewall" || return 1
    fi
}

publish_file() {
    if exists "$2"; then
        regular "$2" && cmp -s "$1" "$2" || fail "existing file differs; inspect $2"
        return
    fi
    mkdir -p "${2%/*}"
    # Publish a complete file atomically without replacing a concurrent file.
    # Linking into the parent (with the intended basename) also refuses directories.
    publish_tmp=$(mktemp -d "${2%/*}/.keenproxy-publish.XXXXXX")
    (umask 022; cat "$1" > "$publish_tmp/${2##*/}") &&
        ln "$publish_tmp/${2##*/}" "${2%/*}/" || fail "cannot register $2"
    case "$2" in "$key_dest") key_added=1 ;; "$feed_dest") feed_added=1 ;; esac
    rm -rf "$publish_tmp"
    publish_tmp=
}

restore_autostart() {
    [ "$autostart_saved" = 1 ] || return 0
    if service_action enabled; then
        [ "$was_enabled" = 1 ] || service_action disable
    else
        [ "$was_enabled" = 0 ] || service_action enable
    fi
}

remove_new_package() {
    db_now=$(db_version "$package") || return 1
    if [ -n "$db_now" ]; then
        if [ "$kind" = apk ]; then package_command del "$package" || return 1
        else package_command remove "$package" || return 1
        fi
        db_now=$(db_version "$package") && [ -z "$db_now" ] || return 1
    fi
    # Never overwrite live files left behind by a partial package operation.
    for path in $paths "$share_path/package-owner"; do
        if exists "$root/$path"; then return 1; fi
    done
}

rollback() {
    [ -n "$work" ] || return 0
    if [ "$new_started" = 1 ]; then service_action stop || return 1; fi
    if [ "$install_attempted" = 1 ]; then remove_new_package || return 1; fi
    if [ "$config_saved" = 1 ]; then
        safe_path etc/keenproxy/config.yaml &&
            { ! exists "$config" || regular "$config"; } &&
            cp -p "$work/config.backup" "$work/config.restore" &&
            mv -f "$work/config.restore" "$config" || return 1
    elif [ "$config_saved" = absent ]; then
        safe_path etc/keenproxy/config.yaml && rm -f "$config" || return 1
    fi
    for path in $paths; do
        if [ -f "$work/previous/$path" ]; then
            safe_path "$path" && ! exists "$root/$path" &&
                cp -p "$work/previous/$path" "$work/restore" &&
                mv "$work/restore" "$root/$path" || return 1
        fi
    done
    restore_autostart || return 1
    if [ "$restart_old" = 1 ]; then
        # Restore management access even if the old interception plan cannot be verified.
        old_firewall=$(config_plan "$binary" "$config") || old_firewall=
        service_action start || return 1
        [ -n "$old_firewall" ] && routing_ready "$old_firewall" || return 1
    fi
    release_forwarding
}

finish() {
    status=$?
    trap - EXIT
    keep=0
    if [ "$complete" = 0 ]; then
        if { [ "$updating" = 0 ] && ! rollback; } ||
            { [ "$updating" = 1 ] && [ "$install_attempted" = 1 ] && ! upgrade_unchanged; }; then
            printf 'KeenProxy: rollback incomplete; do not overwrite package files; recovery directory: %s\n' "$work" >&2
            keep=1
            status=1
        fi
        if [ "$feed_added" = 1 ]; then rm -f "$feed_dest" || status=1; fi
        if [ "$key_added" = 1 ]; then rm -f "$key_dest" || status=1; fi
    fi
    if [ "$held4$held6" != 00 ]; then
        # A guard can remain even after activation has committed.
        keep=1
        status=1
        printf 'KeenProxy: forwarding guard remains active; recover the service from the LAN; recovery directory: %s\n' "$work" >&2
    fi
    if [ -n "$transaction_barrier" ] && [ "$keep" = 0 ]; then
        rm -f "$transaction_barrier" || { keep=1; status=1; }
    fi
    if [ "$action_owned" = 1 ]; then
        rm -f "$action_lock/owner" && rmdir "$action_lock" || status=1
    fi
    if [ -n "$publish_tmp" ]; then rm -rf "$publish_tmp" || status=1; fi
    if [ "$keep" = 0 ] && [ -n "$work" ]; then rm -rf "$work" || status=1; fi
    if [ "$installer_owned" = 1 ]; then rmdir "$installer_lock" || status=1; fi
    exit "$status"
}

work=
installer_owned=0
action_owned=0
transaction_barrier=
publish_tmp=
install_attempted=0
updating=0
complete=0
held4=0
held6=0
restart_old=0
new_started=0
config_saved=0
autostart_saved=0
was_enabled=0
key_added=0
feed_added=0
trap finish EXIT
trap 'exit 1' HUP INT TERM

# Match the bootstrap's legacy mkdir barrier. Its flock-based implementation
# also requires creating the path, so neither installer can enter twice.
if [ -n "$root" ] && [ "$platform:$root" != entware:/opt ]; then
    safe_path var/lock && safe_path var/run/keenproxy || fail 'unsafe installer or service state path'
fi
[ ! -L "$state" ] || fail 'unsafe service state path'
mkdir -p "${installer_lock%/*}"
mkdir "$installer_lock" 2>/dev/null || fail 'installer lock is in use or unrecognized'
installer_owned=1
if exists "$migration" || exists "$fresh_barrier"; then
    fail 'package transaction is interrupted; inspect its recovery directory'
fi

full_version=$(db_version keenproxy) || fail 'cannot query the package database'
lite_version=$(db_version keenproxy-lite) || fail 'cannot query the package database'
if exists "$owner"; then
    regular "$owner" || fail 'invalid package ownership marker'
    case "$(cat "$owner")" in
        keenproxy) [ "$variant" = full ] || fail 'cannot switch package variants in place'
            active_version=$full_version; [ -z "$lite_version" ] || fail 'conflicting packages registered' ;;
        keenproxy-lite) variant=lite
            active_version=$lite_version; [ -z "$full_version" ] || fail 'conflicting packages registered' ;;
        *) fail 'invalid package ownership marker' ;;
    esac
    [ "$migrate" = 0 ] && [ "$platform" = entware ] ||
        fail 'already package-managed; use the package manager for native OpenWrt'
    [ -n "$active_version" ] && regular "$record" && regular "$binary" && [ -x "$binary" ] &&
        regular "$service" && [ -x "$service" ] && grep -Fxq "$marker" "$service" &&
        [ "$(release_field current "$record")" = "v${active_version%-1}" ] &&
        [ "$(release_field variant "$record")" = "$variant" ] ||
        fail 'package database and live installation differ; repair the package before updating'
    updating=1
else
    [ -z "$full_version$lite_version" ] || fail 'package registered but not active; inspect its package-manager status'
    if [ "$migrate" = 1 ]; then
        regular "$service" && [ -x "$service" ] && grep -Fxq "$marker" "$service" &&
            grep -Fq KEENPROXY_SERVICE_LOCK_TOKEN "$service" &&
            regular "$binary" && [ -x "$binary" ] && regular "$record" && regular "$config" ||
            fail 'migration requires a complete managed bootstrap installation'
        [ "$(release_field current "$record")" = "$expected_tag" ] &&
            [ "$(release_field variant "$record")" = "$expected_variant" ] ||
            fail 'installed release or variant changed; migration left it unchanged'
    else
        for path in $paths; do
            if exists "$root/$path"; then fail 'existing installation; only an explicit managed migration is supported'; fi
        done
    fi
fi
required pidof
if [ "$migrate$updating" = 00 ] && pidof keenproxy >/dev/null 2>&1; then
    fail 'stop the existing unmanaged KeenProxy process before installing'
fi
if [ "$platform" = entware ] && [ "$migrate$updating" = 00 ]; then
    for tool in iptables iptables-restore; do
        [ -x "$root/$firewall_path/$tool" ] || fail "install the platform's $tool before running the package installer"
    done
fi
for tool in curl sha256sum; do required "$tool"; done
if regular "$root/etc/ssl/certs/ca-certificates.crt"; then
    export CURL_CA_BUNDLE="$root/etc/ssl/certs/ca-certificates.crt"
fi

if [ -z "$tag" ]; then
    latest=$(curl --proto '=https' --proto-redir '=https' -fsSL --connect-timeout 20 \
        --max-time 30 --retry 2 "$release_page/latest" -o /dev/null -w '%{url_effective}') ||
        fail 'cannot find the latest stable release'
    case "$latest" in "$release_page/tag/"*) tag=${latest#"$release_page/tag/"} ;; esac
    valid_tag "$tag" || fail 'latest release is not a stable version'
fi
package=keenproxy
if [ "$variant" = lite ]; then package=keenproxy-lite; fi
base="$release_page/download/$tag"
pkg_version="${tag#v}-1"
arch=
arch_list=
if [ "$kind" = apk ]; then
    # --print-arch can report the compiled-in machine architecture, not
    # OpenWrt's configured package ABI (e.g. aarch64 vs aarch64_generic).
    if exists "$root/etc/apk/arch"; then
        safe_path etc/apk/arch && regular "$root/etc/apk/arch" || fail 'invalid APK architecture file'
        arch=$(cat "$root/etc/apk/arch")
    else
        arch=$(awk -F"['\"]" '$1 == "DISTRIB_ARCH=" {print $2}' "$root/etc/openwrt_release")
    fi
    pkg_version="${tag#v}-r1"
else
    arch_list=$(package_command print-architecture) || fail 'cannot determine opkg architecture'
    if [ "$platform" = openwrt ]; then
        arch=$(printf '%s\n' "$arch_list" | awk '
            $1 == "arch" && NF == 3 && $2 != "all" && $2 != "noarch" && $3 ~ /^[0-9]+$/ {
                if (!count || $3+0 > best) { best=$3+0; selected=$2; count=1 }
                else if ($3+0 == best) count++
            } END { if (count == 1) print selected; else exit 1 }') || fail 'ambiguous opkg architecture'
    fi
fi
if [ "$platform" = openwrt ]; then
    case "$arch" in ''|*[!a-zA-Z0-9_.-]*) fail 'invalid package architecture' ;; esac
fi
if [ "$updating" = 1 ]; then
    if [ "$active_version" = "$pkg_version" ]; then printf 'KeenProxy %s already installed.\n' "$tag"; exit 0; fi
    package_command compare-versions "$pkg_version" '>>' "$active_version" ||
        fail 'package downgrade is not supported by this installer'
fi

# Stage on persistent storage, not router RAM. Extraction also checks that
# space exists for the candidate while the old installation is still intact.
mkdir -p "$root/$share_path"
work=$(mktemp -d "$root/$share_path/keenproxy-package.XXXXXX")
fetch "$base/SHA256SUMS" "$work/SHA256SUMS"
fetch "$base/$keyname" "$work/$keyname"
verify_digest "$work/$keyname" "$(awk -v name="$keyname" '$2 == name {print $1}' "$work/SHA256SUMS")"
key_dest=
feed_dest=
mkdir "$work/extracted"
if [ "$kind" = apk ]; then
    archive="$work/$package-$pkg_version-$arch.apk"
    mkdir "$work/keys"
    cp "$work/$keyname" "$work/keys/$keyname"
    # APK 3.0.5 fetch takes a name, not a version constraint. The signed
    # package identity supplies the output name, which must match exactly.
    package_command --arch "$arch" --keys-dir "$work/keys" --repositories-file /dev/null --no-cache \
        --repository "$base/packages-$arch.adb" fetch --output "$work" \
        --pkgname-spec '${name}-${version}-${arch}.apk' "$package" &&
        regular "$archive" ||
        fail "cannot fetch requested signed APK $package $pkg_version for $arch"
    package_command --keys-dir "$work/keys" verify "$archive" || fail 'APK signature verification failed'
    package_command --keys-dir "$work/keys" extract --destination "$work/extracted" "$archive" ||
        fail 'cannot extract verified APK; check free storage'
    candidate_root="$work/extracted/usr/share/keenproxy-package/$package"
    key_dest="$root/etc/apk/keys/$keyname"
    feed_dest="$root/etc/apk/repositories.d/keenproxy.list"
    printf '%s/latest/download/packages-%s.adb\n' "$release_page" "$arch" > "$work/feed"
else
    required gzip
    required tar
    fetch "$base/Packages.gz" "$work/Packages.gz"
    gzip -dc "$work/Packages.gz" > "$work/Packages" || fail 'invalid opkg index'
    if [ "$platform" = entware ]; then
        fetch "$base/Packages.rsa" "$work/Packages.rsa"
        openssl dgst -sha256 -verify "$work/$keyname" -signature "$work/Packages.rsa" "$work/Packages" ||
            fail 'Entware index signature verification failed'
    else
        fetch "$base/Packages.sig" "$work/Packages.sig"
        usign -V -p "$work/$keyname" -x "$work/Packages.sig" -m "$work/Packages" ||
            fail 'OpenWrt index signature verification failed'
        fingerprint=$(usign -F -p "$work/$keyname") || fail 'cannot identify the OpenWrt feed key'
        case "$fingerprint" in ''|*[!0-9a-f]*) fail 'invalid OpenWrt feed key fingerprint' ;; esac
        key_dest="$root/etc/opkg/keys/$fingerprint"
        feed_dest="$root/etc/opkg/keenproxy.conf"
        printf 'src/gz keenproxy %s/latest/download\n' "$release_page" > "$work/feed"
    fi
    # The feed mixes Entware and OpenWrt records. Entware may register an ABI
    # that the feed does not ship, so rank only exact Entware index matches.
    selection=$(OPKG_ARCH_LIST="$arch_list" awk -v want="$package" -v ver="$pkg_version" -v arch="$arch" '
        BEGIN {
            if (arch != "") {
                priority[arch] = 0
            } else {
                # Entware rows from packaging/architectures.txt.
                n = split("x64-3.2 armv5-3.2 armv7-3.2 aarch64-3.10 mipsel-3.4 mips-3.4", abis)
                for (i=1; i<=n; i++) supported[abis[i]] = 1
                n = split(ENVIRON["OPKG_ARCH_LIST"], rows, "\n")
                for (i=1; i<=n; i++) {
                    fields = split(rows[i], reg)
                    if (reg[1] != "arch" || !(reg[2] in supported)) continue
                    if (fields != 3 || reg[3] !~ /^[0-9]+$/) { invalid=1; exit }
                    cpu = reg[2]
                    p = reg[3]+0
                    if ((cpu in priority) && priority[cpu] != p) conflict[cpu] = 1
                    priority[cpu] = p
                }
            }
            RS=""; FS="\n"
        }
        {
            for (key in entry) delete entry[key]
            fields=0
            for (i=1; i<=NF; i++) {
                if ($i !~ /^(Package|Version|Architecture|Filename|SHA256sum):/) continue
                colon=index($i, ":")
                key=substr($i, 1, colon-1)
                if (arch == "" && ((key in entry) || $i !~ /^[^:]+: [^[:space:]]+$/)) { invalid=1; exit }
                if (substr($i, colon+1, 1) != " ") continue
                entry[key]=substr($i, colon+2)
                fields++
            }
            name=entry["Package"]; version=entry["Version"]; cpu=entry["Architecture"]
            # A malformed Entware stanza cannot be classified as unrelated.
            if (arch == "" && (fields != 5 || name !~ /^[a-z0-9][a-z0-9+.-]*$/ ||
                version !~ /^[0-9]+\.[0-9]+\.[0-9]+-1$/ || cpu !~ /^[a-zA-Z0-9_.-]+$/)) {
                invalid=1; exit
            }
            if (name == want && version == ver && (cpu in priority)) {
                count[cpu]++
                if (fields == 5 && entry["Filename"] == want "_" ver "_" cpu ".ipk") digest[cpu]=entry["SHA256sum"]
            }
        } END {
            if (invalid) exit 1
            for (cpu in count) {
                if (cpu in conflict) exit 1
                if (selected == "" || priority[cpu] > priority[selected]) {
                    selected=cpu; tied=0
                } else if (priority[cpu] == priority[selected]) tied=1
            }
            if (selected == "" || tied || count[selected] != 1 || digest[selected] == "") exit 1
            print selected, digest[selected]
        }' "$work/Packages") ||
        fail "requested $package $pkg_version${arch:+ for $arch} is not unique in the signed index"
    arch=${selection%% *}
    digest=${selection#* }
    filename="${package}_${pkg_version}_${arch}.ipk"
    archive="$work/$filename"
    fetch "$base/$filename" "$archive"
    verify_digest "$archive" "$digest"
    # The signed IPK is a compressed tar containing its compressed data tar.
    tar -xzf "$archive" -C "$work/extracted" || fail 'cannot unpack verified IPK'
    tar -xzf "$work/extracted/data.tar.gz" -C "$work/extracted" ||
        fail 'cannot extract verified IPK; check free storage'
    rm -f "$work/extracted/data.tar.gz"
    candidate_root="$work/extracted"
    if [ "$platform" = entware ]; then candidate_root="$candidate_root/opt"; fi
fi
candidate="$candidate_root/$binary_path"
candidate_service="$candidate_root/$service_path"
candidate_record="$candidate_root/$share_path/release"
candidate_owner="$candidate_root/$share_path/package-owner"
regular "$candidate" && [ -x "$candidate" ] &&
    regular "$candidate_service" && [ -x "$candidate_service" ] && grep -Fxq "$marker" "$candidate_service" &&
    regular "$candidate_record" && [ "$(release_field current "$candidate_record")" = "$tag" ] &&
    [ "$(release_field variant "$candidate_record")" = "$variant" ] &&
    regular "$candidate_owner" && [ "$(cat "$candidate_owner")" = "$package" ] ||
    fail 'verified archive does not contain the requested release payload'
if [ -n "$feed_dest" ]; then
    for path in "$key_dest" "$feed_dest"; do
        safe_path "${path#"$root"/}" || fail "unsafe feed destination: $path"
    done
fi
if [ "$kind" = opkg ]; then reject_opkg_variant_conflict; fi
if [ "$platform" = openwrt ]; then ensure_openwrt_prerequisites; fi
if [ -n "$feed_dest" ]; then
    publish_file "$work/$keyname" "$key_dest"
    publish_file "$work/feed" "$feed_dest"
fi
if [ "$kind" = apk ]; then
    package_command add --simulate "$archive" || fail 'APK preflight could not resolve the package'
else
    package_command --noaction install "$archive" || fail 'opkg preflight could not resolve the package'
fi

validate_config() {
    planned_firewall=$(config_plan "$candidate" "$config") ||
        fail 'the requested package rejected the retained configuration'
    if [ "$planned_firewall" = nftables ]; then
        [ "$platform" = openwrt ] || fail 'native nftables requires OpenWrt firewall4'
        "$candidate" -check-nft -config "$config" >/dev/null 2>&1 ||
            fail 'candidate nftables preflight failed; run the candidate with -check-nft -config <settings path> for details'
    fi
}
reserve_barrier() {
    printf '%s\n' "$work" > "$work/${1##*/}"
    ln "$work/${1##*/}" "${1%/*}/" || fail 'cannot reserve package transaction marker'
    transaction_barrier=$1
}
if [ "$migrate" = 1 ]; then
    mkdir -p "$state"
    mkdir "$action_lock" 2>/dev/null || fail 'service action is already in progress or interrupted'
    action_owned=1
    printf '%s\n' "$work" > "$action_lock/owner"
    printf '%s\n' "$$" > "$work/installer.pid"
    validate_config
    reserve_barrier "$migration"
    export KEENPROXY_PACKAGE_MIGRATION=1
    if [ "$platform" = openwrt ]; then
        autostart_saved=1
        if service_action enabled; then was_enabled=1; fi
    fi
    check_lifecycle_guard
    if service_action check; then
        hold_forwarding
        restart_old=1
        service_action stop || fail 'the original service did not stop cleanly'
    elif pidof keenproxy >/dev/null 2>&1; then
        fail 'stop the existing unmanaged KeenProxy process before migrating'
    fi
    # Apply may have changed the configuration during preflight. Validate and
    # snapshot it again after stopping the writer, before moving old files.
    regular "$config" || fail 'configuration disappeared during preflight'
    validate_config
    cp -p "$config" "$work/config.backup"
    config_saved=1
    for path in $paths; do
        mkdir -p "$work/previous/${path%/*}"
        mv "$root/$path" "$work/previous/$path" || fail "cannot move previous $path"
    done
elif [ "$updating" = 0 ]; then
    if regular "$config"; then cp -p "$config" "$work/config.backup"; config_saved=1
    else config_saved=absent
    fi
fi
if [ "$migrate" = 0 ]; then reserve_barrier "$fresh_barrier"; fi
was_running=0
if [ "$updating" = 1 ]; then
    check_lifecycle_guard
    snapshot_upgrade > "$work/upgrade.before" || fail 'cannot verify the original package and service state'
    read -r running_state < "$work/upgrade.before"
    if [ "$running_state" = running ]; then
        was_running=1
        validate_config
    fi
fi

install_attempted=1
if [ "$kind" = apk ]; then package_command add "$archive" || fail 'APK installation failed'
else package_command install "$archive" || fail 'opkg installation failed'
fi
installed_version=$(db_version "$package") || fail 'cannot verify installed package'
[ "$installed_version" = "$pkg_version" ] &&
    regular "$owner" && [ "$(cat "$owner")" = "$package" ] &&
    regular "$record" && [ "$(release_field current "$record")" = "$tag" ] &&
    [ "$(release_field variant "$record")" = "$variant" ] &&
    regular "$binary" && [ -x "$binary" ] && cmp -s "$candidate" "$binary" &&
    regular "$service" && [ -x "$service" ] && cmp -s "$candidate_service" "$service" ||
    fail 'requested package was not activated; inspect the package-manager output'
if [ "$migrate" = 1 ]; then
    regular "$config" && cmp -s "$work/config.backup" "$config" || fail 'package changed the retained configuration'
    restore_autostart || fail 'could not preserve service autostart'
    if [ "$restart_old" = 1 ]; then
        new_started=1
        service_action start && routing_ready "$planned_firewall" || fail 'package service did not restore routing'
    fi
fi
if [ "$updating" = 1 ]; then
    if [ "$was_running" = 1 ]; then
        validate_config
        service_action check && routing_ready "$planned_firewall" || fail 'package update did not restore routing'
    fi
    check_lifecycle_guard
elif [ "$migrate" = 0 ]; then
    service_action check || fail 'new package service did not start'
fi
# Activation is committed even if the remaining forwarding guard cannot be removed.
complete=1
release_forwarding || fail 'package installed, but could not release the forwarding guard'
printf 'KeenProxy %s (%s) installed via %s.\n' "$tag" "$package" "$kind"
)
