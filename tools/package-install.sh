#!/bin/sh
unset trusted_pub_sha256 trusted_pem_sha256
trusted_pub_sha256=3ea052e221b9b94826c8f0892a49dadf619bea43ace930547ba8dfbc7acfd255
trusted_pem_sha256=24983685ff1a37d733938751614b136896487f485acc52a13f4f0c87a7f8cdb3
# Install an authenticated KeenProxy package, upgrade it, or migrate a bootstrap release.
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
        '       sh -s -- --migrate --version vX.Y.Z --expect-current vX.Y.Z --expect-variant full|lite [--lite]' \
        '       sh -s -- --upgrade --version vX.Y.Z --expect-current vX.Y.Z --expect-variant full|lite [--lite]'
}
valid_tag() {
    case "$1" in ''|*[!v0-9.]*) return 1 ;; esac
    printf '%s\n' "$1" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$'
}
exists() { [ -e "$1" ] || [ -L "$1" ]; }
regular() { [ -f "$1" ] && [ ! -L "$1" ]; }
release_field() { awk -v field="$1" '$1 == field && NF == 2 {print $2}' "$2"; }
required() { command -v "$1" >/dev/null 2>&1 || fail "dependency error: missing dependency: $1; install it and retry"; }
valid_sha256() {
    case "$1" in *[!0-9a-f]*) return 1 ;; esac
    [ "${#1}" = 64 ]
}
tag_newer() {
    awk -v newer="${1#v}" -v older="${2#v}" 'BEGIN {
        split(newer, a, "."); split(older, b, ".")
        if (a[1]+0 != b[1]+0) exit !(a[1]+0 > b[1]+0)
        if (a[2]+0 != b[2]+0) exit !(a[2]+0 > b[2]+0)
        exit !(a[3]+0 > b[3]+0)
    }'
}

tag=
expected_tag=
expected_variant=
variant=full
lite_requested=0
migrate=0
upgrade=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --version|--expect-current) [ "$#" -ge 2 ] && valid_tag "$2" || fail "invalid value for $1"
            if [ "$1" = --version ]; then tag=$2; else expected_tag=$2; fi
            shift ;;
        --expect-variant) [ "$#" -ge 2 ] || fail 'missing --expect-variant'
            case "$2" in full|lite) expected_variant=$2 ;; *) fail 'invalid expected variant' ;; esac
            shift ;;
        --migrate) migrate=1 ;;
        --upgrade) upgrade=1 ;;
        --lite) variant=lite; lite_requested=1 ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; fail "unknown option: $1" ;;
    esac
    shift
done
if [ "$migrate" = 1 ] && [ "$upgrade" = 1 ]; then
    fail '--migrate and --upgrade cannot be combined'
fi
if [ "$migrate" = 1 ] || [ "$upgrade" = 1 ]; then
    [ -n "$tag" ] && [ -n "$expected_tag" ] && [ -n "$expected_variant" ] ||
        fail "$(if [ "$migrate" = 1 ]; then echo migration; else echo upgrade; fi) requires --version, --expect-current and --expect-variant"
    if [ "$migrate" = 1 ]; then
        if [ "$lite_requested" = 1 ] && [ "$expected_variant" = full ]; then
            fail '--migrate cannot switch variants: --expect-variant full contradicts --lite'
        fi
        if [ "$expected_variant" = lite ]; then variant=lite; fi
    fi
else
    [ -z "$expected_tag$expected_variant" ] || fail 'expected state requires --migrate or --upgrade'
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
# Permit only the stock OpenWrt /var -> tmp relative mapping inside the root.
# Any other symlink, absolute target, or symlink under tmp/cache is unsafe.
safe_native_root_path() {
    rel=$1
    effective=
    while [ -n "$rel" ]; do
        case "$rel" in
            */*) part=${rel%%/*}; rest=${rel#*/} ;;
            *) part=$rel; rest= ;;
        esac
        case "$part" in ''|.|..) return 1 ;; esac
        if [ -z "$effective" ] && [ "$part" = var ] && [ -L "$root/$part" ]; then
            target=$(readlink "$root/$part") || return 1
            [ "$target" = tmp ] || return 1
            effective=tmp
        else
            case "$effective" in
                '') effective=$part ;;
                *) effective="$effective/$part" ;;
            esac
        fi
        [ ! -L "$root/$effective" ] || return 1
        rel=$rest
    done
    return 0
}
paths="$binary_path $service_path $share_path/release"
if [ "$platform" = entware ]; then
    prefs_rel=var/lib/keenproxy/updates/preferences.json
else
    prefs_rel=usr/share/keenproxy/updates/preferences.json
fi
for path in $paths "$share_path/package-owner" "$share_path/keenproxy.pem" \
    "$share_path/migration-in-progress" "$share_path/package-install-in-progress" \
    "$share_path/raw-only" etc/keenproxy/config.yaml etc/keenproxy/token "$prefs_rel"; do
    safe_path "$path" || fail "unsupported symlink destination: $path"
    if exists "$root/$path"; then regular "$root/$path" || fail "not a regular file: $path"; fi
done
binary="$root/$binary_path"
service="$root/$service_path"
record="$root/$share_path/release"
owner="$root/$share_path/package-owner"
migration="$root/$share_path/migration-in-progress"
fresh_barrier="$root/$share_path/package-install-in-progress"
raw_only="$root/$share_path/raw-only"
config="$root/etc/keenproxy/config.yaml"
token_file="$root/etc/keenproxy/token"
prefs_file="$root/$prefs_rel"
state="$root/var/run/keenproxy"
if [ "$platform:$root" = entware:/opt ]; then state=/var/run/keenproxy; fi
installer_lock="$root/var/lock/keenproxy-install.lock"
action_lock="$state/action.lock"
guard4="$root/$firewall_path/iptables"
guard6="$root/$firewall_path/ip6tables"

kind=opkg
if [ "$platform" = openwrt ]; then opkg_label=OpenWrt; else opkg_label=Entware; fi
keyname=keenproxy.pem
release_page=https://github.com/ordo-systems/keen-proxy/releases
feed_url="$release_page/latest/download"
feed_line="src/gz keenproxy $feed_url"
if [ "$platform" = entware ]; then
    [ -x "$root/etc/init.d/rc.unslung" ] || fail 'dependency error: missing Entware (etc/init.d/rc.unslung); install Entware before retrying'
    manager="$root/bin/opkg"
    command -v openssl >/dev/null 2>&1 ||
        fail 'dependency error: missing trusted openssl; install openssl (Entware openssl-util) before retrying'
else
    for path in etc/openwrt_release etc/rc.common sbin/procd; do
        safe_path "$path" && regular "$root/$path" || fail "dependency error: invalid OpenWrt prerequisite: $path"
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
                fail 'dependency error: OpenWrt opkg signature checking must be enabled in /etc/opkg.conf'
            ;;
        25.12|25.12.*)
            kind=apk
            manager="$root/usr/bin/apk"
            if [ ! -x "$manager" ]; then manager="$root/sbin/apk"; fi
            ;;
        *) fail 'supported native releases are OpenWrt 24.10 (opkg) and 25.12 (apk)' ;;
    esac
fi
regular "$manager" && [ -x "$manager" ] || fail "dependency error: missing package manager: $manager"
stock_opkg=0
if [ "$kind" = opkg ]; then
    stock_opkg=1
fi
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
    if [ "$stock_opkg" = 1 ]; then
        unset OPKG_CONF_DIR
        unset OFFLINE_ROOT
    fi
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
# Normalize package-manager status so recovery comparisons work for both modes.
package_status() {
    if [ "$kind" = apk ]; then
        status_text=$(package_command list --installed "$1") || return 1
        status_version=$(printf '%s\n' "$status_text" | awk -v name="$1" '
            $1 ~ ("^" name "-[0-9]") {print substr($1, length(name)+2); exit}') || return 1
        [ -n "$status_version" ] || return 1
        printf 'Version: %s\nStatus: package installed\n%s\n' "$status_version" "$status_text"
    else
        package_command status "$1"
    fi
}

# Verify installed native packages rather than treating a successful add as proof.
native_package_installed() {
    if [ "$kind" = apk ]; then
        installed=$(package_command list --installed "$1") || fail 'could not query OpenWrt APK packages; retry when the package database is available'
    else
        installed=$(package_command list-installed "$1") || fail 'could not query OpenWrt opkg packages; retry when the package database is available'
    fi
    match=$(printf '%s\n' "$installed" | awk -v package="$1" -v kind="$kind" '
        kind == "opkg" && $1 == package && $2 == "-" { print "installed"; exit }
        kind == "apk" && index($1, package "-") == 1 && substr($1, length(package)+2, 1) ~ /[0-9]/ {
            print "installed"; exit
        }') || fail "could not parse OpenWrt $kind installed packages; retry after checking the package manager"
    [ "$match" = installed ]
}

# Local archives depend on virtual iptables/ip6tables. Check the installed
# providers without asking the resolver to replace working tools.
native_firewall_providers() {
    if [ "$kind" = apk ]; then
        package_command info -e iptables >/dev/null 2>&1 && package_command info -e ip6tables >/dev/null 2>&1
    else
        statuses=$(package_command status) || fail 'could not query OpenWrt opkg package providers; retry when the package database is available'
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
        fail "dependency error: cannot identify the OpenWrt firewall backend for ${1##*/}; repair it before retrying"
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
    provision=${1:-provision}
    native_root=
    if [ -n "$root" ]; then native_root=$(cd -P "$root" && pwd -P) || fail 'dependency error: cannot resolve the native root'; fi
    restore="$root/$firewall_path/iptables-restore"
    ipv4=missing
    if exists "$guard4" || exists "$restore"; then
        ipv4=$(native_backend "$guard4") && restore_backend=$(native_backend "$restore") &&
            [ "$ipv4" = "$restore_backend" ] ||
            fail 'dependency error: OpenWrt iptables and iptables-restore backends are missing or inconsistent; repair them manually'
    fi
    ipv6=missing
    if exists "$guard6"; then
        ipv6=$(native_backend "$guard6") ||
            fail 'dependency error: cannot verify the OpenWrt ip6tables backend; repair it manually'
    fi
    case "$ipv4:$ipv6" in
        legacy:legacy|nft:nft|missing:missing|nft:missing|missing:nft) ;;
        *) fail 'dependency error: OpenWrt IPv4 and IPv6 firewall backends are missing or inconsistent; repair them manually' ;;
    esac

    set -- coreutils-stat kmod-ipt-nat-extra kmod-nft-nat
    [ "$ipv4" != missing ] || set -- "$@" iptables-nft
    [ "$ipv6" != missing ] || set -- "$@" ip6tables-nft
    missing=
    for dependency do
        if ! native_package_installed "$dependency"; then missing="$missing $dependency"; fi
    done
    if [ -n "$missing" ]; then
        [ "$provision" = provision ] ||
            fail "dependency error: missing OpenWrt prerequisite packages:$missing; install them with the package manager before updating"
        refresh_status=0
        refresh_output=$(package_command update 2>&1) || refresh_status=$?
        [ -z "$refresh_output" ] || printf '%s\n' "$refresh_output" >&2
        if [ "$kind" = opkg ]; then
            case "$refresh_output" in
                *'Signature check failed'*|*'Remove wrong Signature file'*)
                    fail 'integrity error: could not refresh OpenWrt opkg package indexes: signature verification failed' ;;
            esac
        fi
        [ "$refresh_status" = 0 ] || fail "network error: could not refresh OpenWrt $kind package indexes; check connectivity and retry"
        # All names in this list are literal dependencies selected above.
        if [ "$kind" = apk ]; then
            package_command add $missing || fail "dependency error: could not install OpenWrt packages:$missing"
        else
            package_command install $missing || fail "dependency error: could not install OpenWrt packages:$missing"
        fi
        for dependency do
            native_package_installed "$dependency" || fail "dependency error: OpenWrt prerequisite not installed: $dependency"
        done
    fi

    native_firewall_providers || fail 'dependency error: OpenWrt package database lacks an installed iptables or ip6tables provider'
    expected_backend=nft
    if [ "$ipv4" = legacy ]; then expected_backend=legacy; fi
    for tool in "$guard4" "$restore" "$guard6"; do
        [ "$(native_backend "$tool")" = "$expected_backend" ] ||
            fail 'dependency error: OpenWrt firewall backend is missing or changed; repair it manually'
    done
    stat_tool="$root/usr/bin/stat"
    [ -x "$stat_tool" ] || stat_tool="$root/bin/stat"
    native_tool "$stat_tool" && stat_info=$("$stat_tool" -c '%u %a' "$work" 2>/dev/null) &&
        printf '%s\n' "$stat_info" | grep -Eq '^[0-9]+ [0-7]{1,4}$' ||
        fail 'dependency error: OpenWrt coreutils-stat did not provide a usable stat command'
    "$guard4" -w -t nat -S >/dev/null 2>&1 &&
        printf '*nat\nCOMMIT\n' | "$restore" --noflush --test >/dev/null 2>&1 ||
        fail 'dependency error: OpenWrt iptables NAT or restore probe failed; check the current backend and firewall modules and retry'
)

# opkg status can omit a failed install that info still exposes as preferred.
reject_opkg_variant_conflict() (
    if [ "$package" = keenproxy ]; then opposite=keenproxy-lite; else opposite=keenproxy; fi
    info=$(package_command info "$opposite") || fail "cannot query opkg info for $opposite; retry when the package database is available"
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
            fail "dependency error: opkg has a stale conflicting $opposite record; inspect 'opkg info $opposite' and repair the package state before retrying" ;;
        *) fail "cannot parse opkg info for $opposite; retry after checking the package database" ;;
    esac
)

fetch() {
    fetch_status=0
    curl --proto '=https' --proto-redir '=https' -fsSL --connect-timeout 20 \
        --max-time 240 --retry 2 "$1" -o "$2" || fetch_status=$?
    if [ "$fetch_status" != 0 ]; then
        case "$fetch_status" in
            22) fail "missing release asset: $1 (HTTP error); confirm the release publishes signed package assets for this platform and retry" ;;
            6|7|28|35|52|55|56)
                fail "network error: download failed: $1 (curl exit $fetch_status); check DNS, connectivity, and the clock, then retry" ;;
            *) fail "network error: download failed: $1 (curl exit $fetch_status); check connectivity and retry" ;;
        esac
    fi
}
checksum() {
    sum=$(sha256sum "$1") || return 1
    printf '%s\n' "${sum%% *}"
}
verify_digest() {
    case "$2" in ''|*[!0-9a-f]*) fail "integrity error: invalid SHA-256 entry for ${1##*/}" ;; esac
    [ "${#2}" = 64 ] && [ "$(checksum "$1")" = "$2" ] ||
        fail "integrity error: SHA-256 mismatch for ${1##*/}"
}
# The trusted key digest is a literal in this reviewed script, not an input.
verify_trusted_key() {
    key_file=$1
    key_pin=$2
    key_label=$3
    case "$key_pin" in
        UNCONFIRMED|'')
            fail "integrity error: trusted $key_label SHA-256 pin is unconfigured; refusing to trust release key ${key_file##*/}" ;;
    esac
    valid_sha256 "$key_pin" ||
        fail "integrity error: trusted $key_label SHA-256 pin is invalid; refusing to trust release key ${key_file##*/}"
    [ "$(checksum "$key_file")" = "$key_pin" ] ||
        fail "integrity error: trusted $key_label SHA-256 mismatch for ${key_file##*/}; refusing key substitution"
}
verify_key_continuity() {
    if exists "$1"; then
        regular "$1" || fail "integrity error: unsafe previously trusted $3: $1"
        cmp -s "$2" "$1" ||
            fail "integrity error: previously trusted $3 differs: $1; refusing key substitution"
    fi
}

# Resolve the stock opkg cache path from one narrow supported lists_dir line.
# Live installations use the absolute path directly; offline roots map it under
# the root because package_command passes -o/-f to stock opkg.
resolve_opkg_cache() {
    opkg_conf="$root/etc/opkg.conf"
    if [ "$platform" = openwrt ]; then
        safe_path etc/opkg.conf && regular "$opkg_conf" ||
            fail 'dependency error: invalid OpenWrt /etc/opkg.conf'
        lists_message='dependency error: unsupported OpenWrt opkg lists_dir configuration; expected one absolute "lists_dir ext PATH" in /etc/opkg.conf'
    else
        safe_path etc/opkg.conf && safe_path etc/opkg && regular "$opkg_conf" ||
            fail "dependency error: invalid Entware opkg configuration file: $opkg_conf"
        lists_message='dependency error: unsupported Entware opkg lists_dir configuration; expected one absolute "lists_dir ext PATH" in /opt/etc/opkg.conf'
    fi
    opkg_lists_dir=$(awk '
        /^[[:space:]]*#/ { next }
        /^[[:space:]]*$/ { next }
        $1 == "lists_dir" {
            count++
            if (NF != 3 || $2 != "ext" ||
                $3 !~ "^/[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$") { bad=1; exit }
            n = split($3, parts, "/")
            for (i=2; i<=n; i++) if (parts[i] == "." || parts[i] == "..") { bad=1; exit }
            value=$3
        }
        END {
            if (bad || count != 1 || value == "") exit 1
            print value
        }' "$opkg_conf") || fail "$lists_message"
    if [ -z "$root" ] || { [ "$platform" = entware ] && [ "$root" = /opt ]; }; then
        native_cache_dir=$opkg_lists_dir
    else
        native_cache_dir="$root$opkg_lists_dir"
    fi
    case "$native_cache_dir" in
        /*) ;;
        *) fail "dependency error: invalid $opkg_label opkg cache path" ;;
    esac
    if [ "$platform" = entware ] && [ "$root" = /opt ]; then
        case "$native_cache_dir" in
            "$root"/?*) ;;
            *) fail 'dependency error: invalid Entware opkg cache path' ;;
        esac
    fi
    cache_relative=${native_cache_dir#"$root"}
    while [ "${cache_relative#/}" != "$cache_relative" ]; do cache_relative=${cache_relative#/}; done
    [ -n "$cache_relative" ] || fail "dependency error: invalid $opkg_label opkg cache path"
    if [ "$platform" = openwrt ]; then
        safe_native_root_path "$cache_relative" ||
            fail "dependency error: unsafe OpenWrt opkg cache path: $native_cache_dir"
    else
        safe_path "$cache_relative" ||
            fail "dependency error: unsafe Entware opkg cache path: $native_cache_dir"
    fi
}

# Bind the effective stock opkg config before any update: reject extra lists_dir
# overrides, scan every config for KeenProxy sources/aliases, require one
# canonical line only in keenproxy.conf, and preserve the OpenWrt signature
# policy checks. Entware keeps stock opkg's normal feed configuration.
validate_opkg_config() {
    mode=${1:-allow-missing}
    case "$mode" in
        allow-missing) require_feed=0 ;;
        require-feed) require_feed=1 ;;
        *) fail 'dependency error: invalid opkg config validation mode' ;;
    esac
    resolve_opkg_cache
    if [ "$platform" = openwrt ]; then
        safe_native_root_path var/lock && safe_native_root_path var/run/keenproxy ||
            fail 'unsafe installer or service state path'
    elif [ -n "$root" ] && [ "$platform:$root" != entware:/opt ]; then
        safe_path var/lock && safe_path var/run/keenproxy ||
            fail 'unsafe installer or service state path'
    fi
    feed_conf="$root/etc/opkg/keenproxy.conf"
    if [ "$platform" = openwrt ]; then
        if exists "$feed_conf"; then
            regular "$feed_conf" ||
                fail "dependency error: unsupported OpenWrt opkg configuration file: $feed_conf"
            printf '%s\n' "$feed_line" | cmp -s - "$feed_conf" ||
                fail "integrity error: existing file differs from canonical OpenWrt opkg feed definition; require single canonical $feed_line exactly in $feed_conf"
        fi
    else
        if exists "$feed_conf"; then
            regular "$feed_conf" ||
                fail "dependency error: unsupported Entware opkg configuration file: $feed_conf"
            printf '%s\n' "$feed_line" | cmp -s - "$feed_conf" ||
                fail "integrity error: existing file differs from canonical Entware opkg feed definition; require single canonical $feed_line exactly in $feed_conf"
        fi
    fi
    set -- "$opkg_conf"
    for conf in "$root"/etc/opkg/*.conf; do
        [ -e "$conf" ] || [ -L "$conf" ] || continue
        regular "$conf" || fail "dependency error: unsupported $opkg_label opkg configuration file: $conf"
        set -- "$@" "$conf"
    done
    if [ "$platform" = openwrt ]; then check_sig=1; else check_sig=0; fi
    native_config_result=$(awk -v main="$opkg_conf" -v feed="$feed_conf" -v canonical="$feed_url" -v require="$require_feed" -v check_sig="$check_sig" '
        /^[[:space:]]*#/ { next }
        /^[[:space:]]*$/ { next }
        FILENAME != main && $1 == "lists_dir" {
            if (extra_lists == "") extra_lists = FILENAME ":" FNR
        }
        $1 == "option" {
            name=$2
            if ((name == "force_checksum" || name == "offline_root" ||
                 name == "no_check_certificate") && forbidden == "")
                forbidden = name " " FILENAME ":" FNR
            if (FILENAME == main) {
                if (name == "check_signature") {
                    if (NF == 2) sig_ok++
                    else sig_bad=1
                } else if (name == "verify_program" || name ~ /signature/) {
                    sig_bad=1
                }
            } else if (name == "check_signature" || name == "verify_program" || name ~ /signature/) {
                if (extra_sig == "") extra_sig = FILENAME ":" FNR
            }
        }
        $1 == "src" || $1 == "src/gz" {
            low_name=tolower($2)
            low_url=tolower($3)
            if ($2 == "keenproxy" || low_name ~ /keenproxy/ ||
                index(low_url, "ordo-systems/keen-proxy") > 0 ||
                index(low_url, "keenproxy") > 0 || index(low_url, "keen-proxy") > 0) {
                total++
                if (FILENAME == feed && $1 == "src/gz" && NF == 3 &&
                    $2 == "keenproxy" && $3 == canonical) {
                    good++
                } else {
                    if (bad == "") bad = FILENAME ":" FNR
                }
            }
        }
        END {
            if (forbidden != "") { print "forbidden_option " forbidden; exit 0 }
            if (extra_lists != "") { print "extra_lists " extra_lists; exit 0 }
            if (check_sig && (sig_bad || extra_sig != "" || sig_ok != 1)) {
                detail = extra_sig != "" ? extra_sig : main
                print "signature " detail; exit 0
            }
            if (bad != "") { print "source_bad " bad; exit 0 }
            if (total == 0) { print (require ? "source_missing" : "ok"); exit 0 }
            if (total == 1 && good == 1) { print "ok"; exit 0 }
            print "source_bad " feed; exit 0
        }' "$@") || fail "dependency error: cannot inspect $opkg_label opkg configuration"
    case "$native_config_result" in
        ok) ;;
        source_missing)
            if [ "$platform" = openwrt ]; then
                fail "integrity error: missing canonical KeenProxy opkg source definition in $feed_conf; refusing to refresh feeds"
            else
                fail "integrity error: missing canonical KeenProxy Entware opkg source definition in $feed_conf; refusing to refresh feeds"
            fi ;;
        extra_lists\ *)
            if [ "$platform" = openwrt ]; then
                fail "dependency error: unsupported OpenWrt opkg lists_dir in ${native_config_result#extra_lists }; configure it only in /etc/opkg.conf"
            else
                fail "dependency error: unsupported Entware opkg lists_dir in ${native_config_result#extra_lists }; configure it only in /opt/etc/opkg.conf"
            fi ;;
        forbidden_option\ *)
            forbidden_state=${native_config_result#forbidden_option }
            forbidden_name=${forbidden_state%% *}
            forbidden_location=${forbidden_state#* }
            case "$forbidden_name" in
                force_checksum) forbidden_reason='refusing to bypass package checksum/size enforcement' ;;
                offline_root) forbidden_reason='refusing to redirect package paths' ;;
                no_check_certificate) forbidden_reason='refusing to disable TLS certificate checks' ;;
                *) forbidden_reason='unsupported option' ;;
            esac
            fail "integrity error: unsupported $opkg_label opkg option $forbidden_name at $forbidden_location; $forbidden_reason" ;;
        signature\ *)
            fail "integrity error: OpenWrt opkg signature policy must be enabled once in /etc/opkg.conf without alternate signature or verify_program overrides (${native_config_result#signature })" ;;
        source_bad\ *)
            if [ "$platform" = openwrt ]; then
                fail "integrity error: existing file differs or duplicate KeenProxy opkg source definition; require single canonical $feed_line (${native_config_result#source_bad })"
            else
                fail "integrity error: existing file differs or duplicate KeenProxy Entware opkg source definition; require single canonical $feed_line (${native_config_result#source_bad })"
            fi ;;
        *) fail "dependency error: unexpected $opkg_label opkg configuration state" ;;
    esac
}

# Parse one signed Packages index with the registered architecture declarations
# and require exactly one matching package/version/architecture candidate.
# Every stanza's required fields, filename, and SHA-256 format are validated.
select_signed_opkg_candidate() {
    candidate_index_dir=$1
    candidate_selection=$(OPKG_ARCH_LIST="$arch_list" OPKG_ALLOWED_ARCHES="$allowed_opkg_arches" awk -v want="$package" -v ver="$pkg_version" '
        BEGIN {
            n = split(ENVIRON["OPKG_ALLOWED_ARCHES"], allowed_rows, " ")
            for (i = 1; i <= n; i++) allowed[allowed_rows[i]] = 1
            n = split(ENVIRON["OPKG_ARCH_LIST"], rows, "\n")
            for (i = 1; i <= n; i++) {
                fields = split(rows[i], reg, /[[:space:]]+/)
                if (fields == 3 && reg[1] == "arch" && reg[2] != "all" && reg[2] != "noarch")
                    registered[reg[2]] = 1
            }
            RS = ""
            FS = "\n"
        }
        {
            delete entry
            required = 0
            bad = 0
            for (i = 1; i <= NF; i++) {
                line = $i
                if (line ~ /^(Package|Version|Architecture|Filename|SHA256sum):/) {
                    colon = index(line, ":")
                    key = substr(line, 1, colon - 1)
                    value = substr(line, colon + 1)
                    if (value !~ /^ [^[:space:]]+$/ || (key in entry)) { bad = 1; break }
                    entry[key] = substr(value, 2)
                    required++
                }
            }
            if (bad || required != 5) { invalid = 1; exit }
            name = entry["Package"]
            version = entry["Version"]
            cpu = entry["Architecture"]
            filename = entry["Filename"]
            digest = entry["SHA256sum"]
            if (name !~ /^[a-z0-9][a-z0-9+.-]*$/ ||
                version !~ /^[0-9]+\.[0-9]+\.[0-9]+-1$/ ||
                cpu !~ /^[A-Za-z0-9_.-]+$/ ||
                filename != name "_" version "_" cpu ".ipk" ||
                digest !~ /^[0-9a-f]+$/ || length(digest) != 64) { invalid = 1; exit }
            if (name == want && version == ver) {
                if ((cpu in registered) && (cpu in allowed)) {
                    count++
                    if (count == 1) { selected_cpu = cpu; selected_digest = digest }
                } else if ((cpu in registered) && !(cpu in allowed)) {
                    wrong_platform++
                    if (wrong_cpu == "") wrong_cpu = cpu
                }
            }
        }
        END {
            if (invalid) { print "malformed"; exit }
            if (count > 1) { print "ambiguous " count; exit }
            if (count == 1) { print "ok " selected_cpu " " selected_digest; exit }
            if (wrong_platform > 0) { print "unsupported_arch " wrong_cpu; exit }
            print "missing"; exit
        }' "$candidate_index_dir/Packages") ||
        fail "dependency error: could not parse signed $opkg_label opkg index"
    case "$candidate_selection" in
        malformed)
            fail 'integrity error: malformed entry in the signed index; refusing the KeenProxy feed' ;;
        missing)
            fail "dependency error: expected $opkg_label package $package $pkg_version is missing from the signed index" ;;
        ambiguous\ *)
            fail "integrity error: ambiguous $opkg_label opkg candidates for $package; duplicate or competing entries in the signed index" ;;
        unsupported_arch\ *)
            fail "integrity error: $opkg_label package $package $pkg_version architecture ${candidate_selection#unsupported_arch } is not a shipped $opkg_label architecture; refusing the KeenProxy feed" ;;
        ok\ *)
            verified_arch=$(printf '%s\n' "$candidate_selection" | awk '{print $2}')
            verified_digest=$(printf '%s\n' "$candidate_selection" | awk '{print $3}')
            ;;
        *) fail 'dependency error: unexpected signed opkg candidate state' ;;
    esac
}

# Independently verify the refreshed cached index, pinned signature, and the
# stock opkg list candidate for the expected package/version/ABI.
verify_stock_opkg_candidate() {
    candidate_index_dir=${1:-"$work"}
    validate_opkg_config require-feed
    cache_list="$native_cache_dir/keenproxy"
    if [ "$platform" = openwrt ]; then
        cache_sig="$native_cache_dir/keenproxy.sig"
        [ -f "$cache_list" ] && [ ! -L "$cache_list" ] &&
            [ -f "$cache_sig" ] && [ ! -L "$cache_sig" ] ||
            fail "integrity error: OpenWrt KeenProxy cached index or signature is missing: $cache_list"
        # Canonical Latest is never rewritten to a tag URL; it must serve the
        # requested version, so preserve the stale/different reason and state it.
        cmp -s "$cache_list" "$candidate_index_dir/Packages.gz" ||
            fail "integrity error: OpenWrt KeenProxy cached index is stale or differs from the expected signed release index; signed Latest must match requested/expected version $tag"
        gzip -dc "$cache_list" | cmp -s - "$candidate_index_dir/Packages" ||
            fail 'integrity error: OpenWrt KeenProxy cached index bytes do not verify against the pinned signature'
        cmp -s "$cache_sig" "$candidate_index_dir/Packages.sig" ||
            fail "integrity error: OpenWrt KeenProxy cached signature differs from the expected signed release signature; signed Latest must match requested/expected version $tag"
        usign -V -p "$key_dest" -x "$cache_sig" -m "$candidate_index_dir/Packages" ||
            fail 'integrity error: OpenWrt KeenProxy cached index signature verification failed'
    else
        regular "$cache_list" ||
            fail "integrity error: Entware KeenProxy cached index is missing: $cache_list"
        cached_index="$candidate_index_dir/cached.Packages"
        gzip -dc "$cache_list" > "$cached_index" ||
            fail "integrity error: Entware KeenProxy cached index is not a valid gzip index: $cache_list"
        cmp -s "$cached_index" "$candidate_index_dir/Packages" ||
            fail "integrity error: Entware KeenProxy cached index is stale or differs from the expected signed release index; signed Latest must match requested/expected version $tag"
        regular "$candidate_index_dir/Packages.rsa" ||
            fail 'integrity error: Entware KeenProxy cached index signature is missing'
        openssl dgst -sha256 -verify "$work/$keyname" -signature "$candidate_index_dir/Packages.rsa" "$cached_index" ||
            fail 'integrity error: Entware KeenProxy cached index signature verification failed'
    fi
    select_signed_opkg_candidate "$candidate_index_dir"
    opkg_list_output=$(package_command list 2>/dev/null) ||
        fail "dependency error: cannot list $opkg_label opkg packages; check configured feeds and retry"
    candidate_state=$(printf '%s\n' "$opkg_list_output" | awk -v name="$package" -v version="$pkg_version" '
        $1 == name {
            if (NF < 4 || $2 != "-" || $4 != "-") { bad=1; exit }
            count++
            if (count == 1) actual=$3
        }
        END {
            if (bad) exit 1
            if (count == 0) { print "missing"; exit 0 }
            if (count > 1) { print "ambiguous"; exit 0 }
            if (actual != version) { print "wrong " actual; exit 0 }
            print "ok"
        }') || fail "dependency error: could not parse $opkg_label opkg list output"
    case "$candidate_state" in
        ok) ;;
        missing)
            fail "dependency error: expected $opkg_label package $package $pkg_version is missing from the refreshed feed" ;;
        ambiguous)
            fail "integrity error: ambiguous $opkg_label opkg candidates for $package; duplicate or competing cached feed entries found" ;;
        wrong\ *)
            fail "integrity error: refreshed $opkg_label opkg candidate version does not match expected $package $pkg_version (got ${candidate_state#wrong })" ;;
        *) fail "dependency error: unexpected $opkg_label opkg candidate state" ;;
    esac
}

# Refresh all configured feeds with plain stock opkg update, reject signature
# diagnostics even with exit 0, then verify the KeenProxy cache and candidate.
# Separate opkg invocations cannot pin bytes atomically; callers recheck before install.
refresh_stock_opkg_index() {
    validate_opkg_config require-feed
    update_status=0
    update_output=$(package_command update 2>&1) || update_status=$?
    if [ "$update_status" != 0 ]; then
        [ -z "$update_output" ] || printf '%s\n' "$update_output" >&2
        fail "dependency error: $opkg_label opkg update failed (exit $update_status); check configured feeds and retry"
    fi
    case "$update_output" in
        *'Signature check failed'*|*'Remove wrong Signature file'*|*'Failed to decode signature'*)
            [ -z "$update_output" ] || printf '%s\n' "$update_output" >&2
            fail "integrity error: $opkg_label opkg update reported a signature verification failure; refusing the KeenProxy feed" ;;
    esac
    verify_stock_opkg_candidate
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
# 0: a release guard rule is present; 1: confirmed absent; 2: cannot check.
guard_family_state() {
    guard_probe_family=$1
    case "$guard_probe_family" in
        iptables) guard_probe_path=$guard4 ;;
        ip6tables) guard_probe_path=$guard6 ;;
        *) return 2 ;;
    esac
    [ -x "$guard_probe_path" ] || return 2
    guard_probe_rules=$(LC_ALL=C "$guard_probe_path" -w -t filter -S FORWARD 2>/dev/null) || return 2
    guard_probe_match=0
    printf '%s\n' "$guard_probe_rules" | grep -Fxq \
        -e '-A FORWARD -m comment --comment keenproxy-release-guard -j DROP' \
        -e '-A FORWARD -m comment --comment "keenproxy-release-guard" -j DROP' || guard_probe_match=$?
    case "$guard_probe_match" in
        0) return 0 ;;
        1) ;;
        *) return 2 ;;
    esac
    guard_probe_status=0
    guard_probe_error=$(LC_ALL=C guard_rule "$guard_probe_path" -C 2>&1) || guard_probe_status=$?
    case "$guard_probe_status" in
        0) return 0 ;;
        1)
            case "$guard_probe_error" in
                *'Bad rule (does a matching rule exist in that chain?).') return 1 ;;
                *) return 2 ;;
            esac ;;
        *) return 2 ;;
    esac
}
# Both families are required so a retained marker cannot hide an IPv6 guard
# when ip6tables is missing.
forwarding_guard_present() {
    for guard_probe_family in iptables ip6tables; do
        guard_probe_state=0
        guard_family_state "$guard_probe_family" || guard_probe_state=$?
        case "$guard_probe_state" in
            0) return 0 ;;
            1) ;;
            *) return 2 ;;
        esac
    done
    return 1
}
remove_guard() {
    guard_remove_family=$1
    case "$guard_remove_family" in
        iptables) guard_remove_path=$guard4 ;;
        ip6tables) guard_remove_path=$guard6 ;;
        *) return 1 ;;
    esac
    delete_status=0
    delete_error=$(LC_ALL=C guard_rule "$guard_remove_path" -D 2>&1) || delete_status=$?
    if [ "$delete_status" = 0 ]; then return 0; fi
    guard_remove_probe=0
    guard_family_state "$guard_remove_family" || guard_remove_probe=$?
    case "$guard_remove_probe" in
        1) return 0 ;;
        0) reason='rule is still present' ;;
        *) reason='could not verify that the rule is absent' ;;
    esac
    printf 'KeenProxy: could not release %s forwarding guard: %s\n' "$guard_remove_family" "$reason" >&2
    if [ -n "$delete_error" ]; then printf '%s\n' "$delete_error" >&2; fi
    return 1
}
release_forwarding() {
    if [ "$held4" = 1 ]; then
        remove_guard iptables || return 1
        held4=0
    fi
    if [ "$held6" = 1 ]; then
        remove_guard ip6tables || return 1
        held6=0
    fi
}
hold_forwarding() {
    if [ ! -x "$guard4" ]; then
        guard_setup_unresolved=1
        fail 'iptables is required to guard migration'
    fi
    if [ "$platform" = openwrt ]; then
        if ! command -v uci >/dev/null 2>&1 || ! command -v nft >/dev/null 2>&1; then
            guard_setup_unresolved=1
            fail 'uci and nft are required to check for OpenWrt flow offloading'
        fi
        for option in flow_offloading flow_offloading_hw; do
            case "$(uci -q get "firewall.@defaults[0].$option" 2>/dev/null || :)" in
                1|on|true|yes)
                    guard_setup_unresolved=1
                    fail 'disable OpenWrt flow offloading before migrating' ;;
            esac
        done
        if nft list flowtable inet fw4 ft >/dev/null 2>&1; then
            guard_setup_unresolved=1
            fail 'reload the OpenWrt firewall with flow offloading disabled before migrating'
        fi
    fi
    ipv6_forwarding=0
    for control in /proc/sys/net/ipv6/conf/*/forwarding; do
        if [ -r "$control" ] && [ "$(cat "$control")" = 1 ]; then
            ipv6_forwarding=1
            break
        fi
    done
    # An existing guard or an inconclusive probe belongs to another or
    # uncertain transaction. Preserve the marker and work instead of adding a
    # guard or stopping the old service.
    guard_probe_state=0
    guard_family_state iptables || guard_probe_state=$?
    case "$guard_probe_state" in
        0)
            guard_setup_unresolved=1
            fail 'existing IPv4 forwarding guard; recover the previous update before migrating' ;;
        1) ;;
        *)
            guard_setup_unresolved=1
            fail 'cannot verify the IPv4 forwarding guard; repair the firewall tools before migrating' ;;
    esac
    if [ -x "$guard6" ]; then
        guard_probe_state=0
        guard_family_state ip6tables || guard_probe_state=$?
        case "$guard_probe_state" in
            0)
                guard_setup_unresolved=1
                fail 'existing IPv6 forwarding guard; recover the previous update before migrating' ;;
            1) ;;
            *)
                guard_setup_unresolved=1
                fail 'cannot verify the IPv6 forwarding guard; repair the firewall tools before migrating' ;;
        esac
    elif [ "$ipv6_forwarding" = 1 ]; then
        guard_setup_unresolved=1
        fail 'could not guard IPv6 forwarding; service left unchanged'
    fi
    # Mark unresolved before insertion so a signal or failed command before the
    # held flag is recorded cannot discard a newly created guard.
    guard_setup_unresolved=1
    if ! guard_rule "$guard4" -I; then
        fail 'could not guard IPv4 forwarding; service left unchanged'
    fi
    held4=1
    guard_setup_unresolved=0
    if [ "$ipv6_forwarding" = 1 ]; then
        guard_setup_unresolved=1
        if ! guard_rule "$guard6" -I; then
            fail 'could not guard IPv6 forwarding; service left unchanged'
        fi
        held6=1
        guard_setup_unresolved=0
    fi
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
        1)
            guard_setup_unresolved=1
            fail 'package forwarding guard remains active; recover the service from the LAN' ;;
        *)
            guard_setup_unresolved=1
            fail 'cannot verify the package forwarding guard' ;;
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
    status_text=$(package_status "$package") || return 1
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
        regular "$2" && cmp -s "$1" "$2" || fail "integrity error: existing file differs; inspect $2"
        return
    fi
    mkdir -p "${2%/*}"
    # Publish a complete file atomically without replacing a concurrent file.
    # Linking into the parent (with the intended basename) also refuses directories.
    publish_tmp=$(mktemp -d "${2%/*}/.keenproxy-publish.XXXXXX")
    (umask 022; cat "$1" > "$publish_tmp/${2##*/}") &&
        ln "$publish_tmp/${2##*/}" "${2%/*}/" || fail "cannot register $2"
    case "$2" in "$key_dest") key_added=1 ;; "$feed_dest") feed_added=1 ;; esac
    if ! rm -rf "$publish_tmp"; then
        fail "cleanup failed: could not remove publish temporary directory $publish_tmp; recovery directory: $work"
    fi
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

restore_retained() {
    if [ "$token_saved" = 1 ]; then
        safe_path etc/keenproxy/token &&
            { ! exists "$token_file" || regular "$token_file"; } &&
            cp -p "$work/token.backup" "$work/token.restore" &&
            mv -f "$work/token.restore" "$token_file" || return 1
    elif [ "$token_saved" = absent ]; then
        if exists "$token_file"; then
            safe_path etc/keenproxy/token && regular "$token_file" && rm -f "$token_file" || return 1
        fi
    fi
    if [ "$prefs_saved" = 1 ]; then
        safe_path "$prefs_rel" &&
            { ! exists "$prefs_file" || regular "$prefs_file"; } &&
            cp -p "$work/prefs.backup" "$work/prefs.restore" &&
            mv -f "$work/prefs.restore" "$prefs_file" || return 1
    elif [ "$prefs_saved" = absent ]; then
        if exists "$prefs_file"; then
            safe_path "$prefs_rel" && regular "$prefs_file" && rm -f "$prefs_file" || return 1
        fi
    fi
    if [ "$raw_only_saved" = 1 ]; then
        safe_path "$share_path/raw-only" &&
            { ! exists "$raw_only" || regular "$raw_only"; } &&
            cp -p "$work/raw-only.backup" "$work/raw-only.restore" &&
            mv -f "$work/raw-only.restore" "$raw_only" || return 1
    elif [ "$raw_only_saved" = absent ]; then
        if exists "$raw_only"; then
            safe_path "$share_path/raw-only" && regular "$raw_only" && rm -f "$raw_only" || return 1
        fi
    fi
}

verify_retained() {
    if [ "$token_saved" = 1 ]; then
        regular "$token_file" && cmp -s "$work/token.backup" "$token_file" || return 1
    elif [ "$token_saved" = absent ]; then
        ! exists "$token_file" || return 1
    fi
    if [ "$prefs_saved" = 1 ]; then
        regular "$prefs_file" && cmp -s "$work/prefs.backup" "$prefs_file" || return 1
    elif [ "$prefs_saved" = absent ]; then
        ! exists "$prefs_file" || return 1
    fi
    if [ "$raw_only_saved" = 1 ]; then
        regular "$raw_only" && cmp -s "$work/raw-only.backup" "$raw_only" || return 1
    elif [ "$raw_only_saved" = absent ]; then
        ! exists "$raw_only" || return 1
    fi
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
    restore_retained || return 1
    restore_autostart || return 1
    if [ "$restart_old" = 1 ]; then
        # Restore management access even if the old interception plan cannot be verified.
        old_firewall=$(config_plan "$binary" "$config") || old_firewall=
        service_action start || return 1
        [ -n "$old_firewall" ] && routing_ready "$old_firewall" || return 1
    fi
    release_forwarding
}

mark_failed() {
    if [ "$status" = 0 ]; then status=1; fi
}
cleanup_failure() {
    cleanup_failed=1
    keep=1
    mark_failed
    if [ -n "$work" ]; then
        printf 'KeenProxy: cleanup failed: %s; recovery directory: %s\n' "$1" "$work" >&2
    else
        printf 'KeenProxy: cleanup failed: %s\n' "$1" >&2
    fi
}
finish() {
    status=$?
    trap - EXIT
    keep=0
    cleanup_failed=0
    if [ "$complete" = 0 ]; then
        if { [ "$updating" = 0 ] && ! rollback; } ||
            { [ "$updating" = 1 ] && [ "$install_attempted" = 1 ] && ! upgrade_unchanged; }; then
            printf 'KeenProxy: rollback incomplete; do not overwrite package files; recovery directory: %s\n' "$work" >&2
            keep=1
            mark_failed
        fi
        if [ "$feed_added" = 1 ]; then
            if ! rm -f "$feed_dest"; then
                cleanup_failure "could not remove feed file $feed_dest"
            fi
        fi
        if [ "$key_added" = 1 ]; then
            if ! rm -f "$key_dest"; then
                cleanup_failure "could not remove key file $key_dest"
            fi
        fi
    fi
    if [ "$held4$held6" != 00 ] || [ "$guard_setup_unresolved" = 1 ]; then
        guard_probe_state=0
        forwarding_guard_present || guard_probe_state=$?
        case "$guard_probe_state" in
            0)
                keep=1
                mark_failed
                printf 'KeenProxy: forwarding guard remains active; recover the service from the LAN; recovery directory: %s\n' "$work" >&2 ;;
            1)
                held4=0
                held6=0
                guard_setup_unresolved=0 ;;
            *)
                keep=1
                mark_failed
                printf 'KeenProxy: cannot verify that forwarding guards are absent; recover the service from the LAN; recovery directory: %s\n' "$work" >&2 ;;
        esac
    fi
    if [ -n "$transaction_barrier" ] && [ "$keep" = 0 ]; then
        if ! rm -f "$transaction_barrier"; then
            cleanup_failure "could not remove package transaction marker $transaction_barrier"
        fi
    fi
    if [ "$action_owned" = 1 ]; then
        if ! { rm -f "$action_lock/owner" && rmdir "$action_lock"; }; then
            cleanup_failure "could not release service action lock $action_lock"
        fi
    fi
    if [ -n "$publish_tmp" ]; then
        if ! rm -rf "$publish_tmp"; then
            cleanup_failure "could not remove publish temporary directory $publish_tmp"
        fi
    fi
    if [ "$installer_owned" = 1 ]; then
        if ! rmdir "$installer_lock"; then
            cleanup_failure "could not release installer lock $installer_lock"
        fi
    fi
    if [ "$keep" = 0 ] && [ -n "$work" ]; then
        if ! rm -rf "$work"; then
            cleanup_failed=1
            mark_failed
            printf 'KeenProxy: cleanup failed: could not remove recovery directory: %s\n' "$work" >&2
        fi
    fi
    if [ "$complete" = 1 ] && [ "$status" = 0 ] && [ "$keep" = 0 ] && [ "$cleanup_failed" = 0 ]; then
        printf 'KeenProxy %s (%s) installed via %s.\n' "$tag" "$package" "$kind"
    fi
    exit "$status"
}

work=
candidate=
candidate_service=
installer_owned=0
action_owned=0
transaction_barrier=
publish_tmp=
cleanup_failed=0
install_attempted=0
updating=0
complete=0
held4=0
held6=0
guard_setup_unresolved=0
restart_old=0
new_started=0
config_saved=0
token_saved=0
prefs_saved=0
raw_only_saved=0
autostart_saved=0
was_enabled=0
key_added=0
feed_added=0
trap finish EXIT
trap 'exit 1' HUP INT TERM

if [ "$stock_opkg" = 1 ]; then
    if [ -n "${OPKG_CONF_DIR:-}" ]; then
        if [ "$platform" = openwrt ]; then
            fail 'integrity error: OPKG_CONF_DIR is not supported for native OpenWrt opkg operations; unset it and retry'
        else
            fail 'integrity error: OPKG_CONF_DIR is not supported for Entware opkg operations; unset it and retry'
        fi
    fi
    if [ -n "${OFFLINE_ROOT:-}" ]; then
        if [ "$platform" = openwrt ]; then
            fail 'integrity error: OFFLINE_ROOT is not supported for native OpenWrt opkg operations; unset it and retry'
        else
            fail 'integrity error: OFFLINE_ROOT is not supported for Entware opkg operations; unset it and retry'
        fi
    fi
    unset OPKG_CONF_DIR
    unset OFFLINE_ROOT
    validate_opkg_config allow-missing
fi

# Match the bootstrap's legacy mkdir barrier. Its flock-based implementation
# also requires creating the path, so neither installer can enter twice.
if [ -n "$root" ] && [ "$platform:$root" != entware:/opt ]; then
    if [ "$platform" = openwrt ] && [ "$stock_opkg" = 1 ]; then
        safe_native_root_path var/lock && safe_native_root_path var/run/keenproxy ||
            fail 'unsafe installer or service state path'
    else
        safe_path var/lock && safe_path var/run/keenproxy ||
            fail 'unsafe installer or service state path'
    fi
fi
[ ! -L "$state" ] || fail 'unsafe service state path'
mkdir -p "${installer_lock%/*}"
mkdir "$installer_lock" 2>/dev/null || fail 'installer lock is in use or unrecognized'
installer_owned=1
if exists "$migration" || exists "$fresh_barrier"; then
    fail 'package transaction is interrupted; inspect its recovery directory'
fi

full_version=$(db_version keenproxy) || fail 'dependency error: cannot query the package database; retry when the package manager is available'
lite_version=$(db_version keenproxy-lite) || fail 'dependency error: cannot query the package database; retry when the package manager is available'
if exists "$owner"; then
    regular "$owner" || fail 'invalid package ownership marker'
    case "$(cat "$owner")" in
        keenproxy) [ "$variant" = full ] || fail 'cannot switch package variants in place'
            active_version=$full_version; [ -z "$lite_version" ] || fail 'conflicting packages registered' ;;
        keenproxy-lite) variant=lite
            active_version=$lite_version; [ -z "$full_version" ] || fail 'conflicting packages registered' ;;
        *) fail 'invalid package ownership marker' ;;
    esac
    if [ "$migrate" = 1 ]; then
        fail 'already package-managed; migration left it unchanged'
    elif [ "$platform" = entware ] || [ "$upgrade" = 1 ]; then
        updating=1
    else
        fail 'already package-managed; use --upgrade or the package manager for native OpenWrt updates'
    fi
    installed_tag=$(release_field current "$record")
    installed_variant=$(release_field variant "$record")
    case "$kind" in
        apk) installed_db_version="${installed_tag#v}-r1" ;;
        *) installed_db_version="${installed_tag#v}-1" ;;
    esac
    [ -n "$active_version" ] && valid_tag "$installed_tag" &&
        [ "$active_version" = "$installed_db_version" ] &&
        regular "$record" && regular "$binary" && [ -x "$binary" ] &&
        regular "$service" && [ -x "$service" ] && grep -Fxq "$marker" "$service" &&
        [ "$installed_variant" = "$variant" ] ||
        fail 'package database and live installation differ; repair the package before updating'
    if [ "$upgrade" = 1 ]; then
        [ "$installed_tag" = "$expected_tag" ] ||
            fail "installed release changed; upgrade left it unchanged (expected $expected_tag, installed $installed_tag)"
        [ "$variant" = "$expected_variant" ] ||
            fail "installed variant changed; upgrade left it unchanged (expected $expected_variant, installed $variant)"
    fi
    current_tag=$installed_tag
else
    [ -z "$full_version$lite_version" ] || fail 'package registered but not active; inspect its package-manager status'
    if [ "$upgrade" = 1 ]; then
        fail 'upgrade requires a package-managed installation; migration left it unchanged'
    fi
    if [ "$migrate" = 1 ]; then
        regular "$service" && [ -x "$service" ] && grep -Fxq "$marker" "$service" &&
            grep -Fq KEENPROXY_SERVICE_LOCK_TOKEN "$service" &&
            regular "$binary" && [ -x "$binary" ] && regular "$record" && regular "$config" ||
            fail 'migration requires a complete managed bootstrap installation'
        installed_tag=$(release_field current "$record")
        installed_variant=$(release_field variant "$record")
        [ "$installed_tag" = "$expected_tag" ] && [ "$installed_variant" = "$expected_variant" ] ||
            fail 'installed release or variant changed; migration left it unchanged'
        if [ "$tag" != "$installed_tag" ] && ! tag_newer "$tag" "$installed_tag"; then
            fail 'package downgrade is not supported by this installer'
        fi
        current_tag=$installed_tag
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
# Entware firewall tools are shared prerequisites for fresh, migration and update.
if [ "$platform" = entware ]; then
    for tool in iptables iptables-restore; do
        [ -x "$root/$firewall_path/$tool" ] ||
            fail "dependency error: missing Entware prerequisite $root/$firewall_path/$tool; install compatible iptables and iptables-restore before retrying"
    done
fi
for tool in curl sha256sum; do required "$tool"; done
if regular "$root/etc/ssl/certs/ca-certificates.crt"; then
    export CURL_CA_BUNDLE="$root/etc/ssl/certs/ca-certificates.crt"
fi

if [ -z "$tag" ]; then
    latest_status=0
    latest=$(curl --proto '=https' --proto-redir '=https' -fsSL --connect-timeout 20 \
        --max-time 30 --retry 2 "$release_page/latest" -o /dev/null -w '%{url_effective}') || latest_status=$?
    if [ "$latest_status" != 0 ]; then
        case "$latest_status" in
            22) fail 'missing release: cannot find the latest stable release; select --version explicitly and retry' ;;
            *) fail 'network error: cannot find the latest stable release; check connectivity and retry' ;;
        esac
    fi
    case "$latest" in "$release_page/tag/"*) tag=${latest#"$release_page/tag/"} ;; esac
    valid_tag "$tag" || fail 'latest release is not a stable version'
fi
package=keenproxy
if [ "$variant" = lite ]; then package=keenproxy-lite; fi
base="$release_page/download/$tag"
pkg_version="${tag#v}-1"
arch=
arch_list=
allowed_opkg_arches=
verified_arch=
verified_digest=
if [ "$kind" = apk ]; then
    # --print-arch can report the compiled-in machine architecture, not
    # OpenWrt's configured package ABI (e.g. aarch64 vs aarch64_generic).
    if exists "$root/etc/apk/arch"; then
        safe_path etc/apk/arch && regular "$root/etc/apk/arch" || fail 'dependency error: invalid APK architecture file'
        arch=$(cat "$root/etc/apk/arch")
    else
        arch=$(awk -F"['\"]" '$1 == "DISTRIB_ARCH=" {print $2}' "$root/etc/openwrt_release")
    fi
    pkg_version="${tag#v}-r1"
else
    if [ "$platform" = entware ]; then
        allowed_opkg_arches='x64-3.2 armv5-3.2 armv7-3.2 aarch64-3.10 mipsel-3.4 mips-3.4'
    else
        allowed_opkg_arches='x86_64 i386_pentium4 arm_arm1176jzf-s_vfp arm_arm926ej-s arm_cortex-a15_neon-vfpv4 arm_cortex-a5_vfpv4 arm_cortex-a7 arm_cortex-a7_neon-vfpv4 arm_cortex-a7_vfpv4 arm_cortex-a8_vfpv3 arm_cortex-a9 arm_cortex-a9_neon arm_cortex-a9_vfpv3-d16 arm_fa526 arm_xscale aarch64_cortex-a53 aarch64_cortex-a72 aarch64_cortex-a76 aarch64_generic mipsel_24kc mipsel_24kc_24kf mipsel_74kc mipsel_mips32 mips_24kc mips_mips32 mips_4kec'
    fi
    arch_list=$(package_command print-architecture) || fail 'dependency error: cannot determine opkg architecture; check opkg print-architecture and retry'
    arch_list=$(printf '%s\n' "$arch_list" | awk '
        {
            line=$0
            sub(/^[[:space:]]+/, "", line)
            sub(/[[:space:]]+$/, "", line)
            if (line == "" || line ~ /^#/) next
            n = split(line, fields, /[[:space:]]+/)
            if (n != 3 || fields[1] != "arch" || fields[2] !~ /^[A-Za-z0-9_.-]+$/ ||
                fields[3] !~ /^[0-9]+$/) exit 1
            if (fields[2] in seen) {
                if (seen[fields[2]] != fields[3]) exit 1
                next
            }
            seen[fields[2]]=fields[3]
            order[++count]=fields[2]
        }
        END {
            if (count == 0) exit 1
            for (i=1; i<=count; i++) printf "arch %s %s\n", order[i], seen[order[i]]
        }') || fail 'dependency error: invalid opkg architecture declaration'
    if [ "$platform" = openwrt ]; then
        arch=$(printf '%s\n' "$arch_list" | awk '
            $1 == "arch" && NF == 3 && $2 != "all" && $2 != "noarch" && $3 ~ /^[0-9]+$/ {
                if (!count || $3+0 > best) { best=$3+0; selected=$2; count=1 }
                else if ($3+0 == best) count++
            } END { if (count == 1) print selected; else exit 1 }') || fail 'dependency error: ambiguous opkg architecture; select one architecture and retry'
    fi
fi
if [ "$platform" = openwrt ]; then
    case "$arch" in ''|*[!a-zA-Z0-9_.-]*) fail 'dependency error: invalid package architecture' ;; esac
fi
if [ "$updating" = 1 ]; then
    if [ "$active_version" = "$pkg_version" ]; then printf 'KeenProxy %s already installed.\n' "$tag"; exit 0; fi
    if [ "$stock_opkg" = 1 ] && tag_newer "$current_tag" "$tag"; then
        printf 'KeenProxy %s is already newer than %s; leaving it installed.\n' "$current_tag" "$tag"
        exit 0
    fi
    tag_newer "$tag" "$current_tag" || fail 'package downgrade is not supported by this installer'
fi

# Stage on persistent storage, not router RAM. Extraction also checks that
# space exists for the candidate while the old installation is still intact.
mkdir -p "$root/$share_path"
work=$(mktemp -d "$root/$share_path/keenproxy-package.XXXXXX")
# Every package transaction records the live installer before its marker.
(umask 077; printf '%s\n' "$$" > "$work/installer.pid") ||
    fail 'cannot record installer PID in the recovery directory'
fetch "$base/SHA256SUMS" "$work/SHA256SUMS"
fetch "$base/$keyname" "$work/$keyname"
verify_digest "$work/$keyname" "$(awk -v name="$keyname" '$2 == name {print $1}' "$work/SHA256SUMS")"
if [ "$keyname" = keenproxy.pub ]; then
    key_pin=$trusted_pub_sha256
    key_label='usign public key'
else
    key_pin=$trusted_pem_sha256
    key_label='RSA public key'
fi
verify_trusted_key "$work/$keyname" "$key_pin" "$key_label"
key_dest=
feed_dest=
if [ "$platform" = entware ]; then
    key_dest="$root/$share_path/keenproxy.pem"
    feed_dest="$root/etc/opkg/keenproxy.conf"
    verify_key_continuity "$key_dest" "$work/$keyname" 'Entware release key'
    printf '%s\n' "$feed_line" > "$work/feed"
elif [ "$kind" = apk ]; then
    key_dest="$root/etc/apk/keys/$keyname"
    feed_dest="$root/etc/apk/repositories.d/keenproxy.list"
    if exists "$feed_dest" && ! exists "$key_dest"; then
        fail "integrity error: existing OpenWrt APK feed has a missing or different trusted key: $feed_dest; refusing key substitution"
    fi
    verify_key_continuity "$key_dest" "$work/$keyname" 'OpenWrt APK release key'
fi
if [ "$platform" != entware ]; then mkdir "$work/extracted"; fi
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
        fail "dependency error: cannot fetch requested signed APK $package $pkg_version for $arch; verify the architecture and signed feed, then retry"
    package_command --keys-dir "$work/keys" verify "$archive" || fail 'integrity error: APK signature verification failed'
    package_command --keys-dir "$work/keys" extract --destination "$work/extracted" "$archive" ||
        fail 'integrity error: cannot extract verified APK; check free storage'
    candidate_root="$work/extracted/usr/share/keenproxy-package/$package"
    printf '%s/latest/download/packages-%s.adb\n' "$release_page" "$arch" > "$work/feed"
else
    required gzip
    if [ "$platform" = openwrt ]; then required tar; fi
    fetch "$base/Packages.gz" "$work/Packages.gz"
    gzip -dc "$work/Packages.gz" > "$work/Packages" || fail 'integrity error: invalid opkg index'
    if [ "$platform" = entware ]; then
        fetch "$base/Packages.rsa" "$work/Packages.rsa"
        openssl dgst -sha256 -verify "$work/$keyname" -signature "$work/Packages.rsa" "$work/Packages" ||
            fail 'integrity error: Entware index signature verification failed'
    else
        fetch "$base/Packages.sig" "$work/Packages.sig"
        usign -V -p "$work/$keyname" -x "$work/Packages.sig" -m "$work/Packages" ||
            fail 'integrity error: OpenWrt index signature verification failed'
        fingerprint=$(usign -F -p "$work/$keyname") || fail 'integrity error: cannot identify the OpenWrt feed key'
        case "$fingerprint" in ''|*[!0-9a-f]*) fail 'integrity error: invalid OpenWrt feed key fingerprint' ;; esac
        key_dest="$root/etc/opkg/keys/$fingerprint"
        feed_dest="$root/etc/opkg/keenproxy.conf"
        if exists "$feed_dest" && ! exists "$key_dest"; then
            fail "integrity error: existing OpenWrt opkg feed has a missing or different trusted key: $feed_dest; refusing key substitution"
        fi
        verify_key_continuity "$key_dest" "$work/$keyname" 'OpenWrt opkg release key'
        printf '%s\n' "$feed_line" > "$work/feed"
    fi
    select_signed_opkg_candidate "$work"
    if [ "$platform" = openwrt ]; then
        stage_opkg_ipk() {
            opkg_payload_dir=$1
            filename="${package}_${pkg_version}_${verified_arch}.ipk"
            archive="$opkg_payload_dir/$filename"
            fetch "$base/$filename" "$archive"
            verify_digest "$archive" "$verified_digest"
            # The signed IPK is a compressed tar containing its compressed data tar.
            tar -xzf "$archive" -C "$opkg_payload_dir/extracted" || fail 'cannot unpack verified IPK'
            tar -xzf "$opkg_payload_dir/extracted/data.tar.gz" -C "$opkg_payload_dir/extracted" ||
                fail 'cannot extract verified IPK; check free storage'
            rm -f "$opkg_payload_dir/extracted/data.tar.gz"
            candidate_root="$opkg_payload_dir/extracted"
        }
        stage_opkg_ipk "$work"
    fi
fi
validate_candidate_payload() {
candidate="$candidate_root/$binary_path"
candidate_service="$candidate_root/$service_path"
candidate_record="$candidate_root/$share_path/release"
candidate_owner="$candidate_root/$share_path/package-owner"
regular "$candidate" && [ -x "$candidate" ] &&
    regular "$candidate_service" && [ -x "$candidate_service" ] && grep -Fxq "$marker" "$candidate_service" &&
    regular "$candidate_record" && [ "$(release_field current "$candidate_record")" = "$tag" ] &&
    [ "$(release_field variant "$candidate_record")" = "$variant" ] &&
    regular "$candidate_owner" && [ "$(cat "$candidate_owner")" = "$package" ] ||
    fail 'integrity error: verified archive does not contain the requested release payload'
}
if [ "$platform" != entware ]; then validate_candidate_payload; fi
if [ -n "$key_dest" ] || [ -n "$feed_dest" ]; then
    for path in "$key_dest" "$feed_dest"; do
        [ -n "$path" ] || continue
        safe_path "${path#"$root"/}" || fail "unsafe feed destination: $path"
    done
fi
if [ "$kind" = opkg ]; then reject_opkg_variant_conflict; fi
if [ "$platform" = openwrt ]; then
    if [ "$updating" = 1 ]; then
        ensure_openwrt_prerequisites verify
    else
        ensure_openwrt_prerequisites provision
    fi
fi
if [ -n "$key_dest" ]; then
    publish_file "$work/$keyname" "$key_dest"
fi
if [ -n "$feed_dest" ]; then
    publish_file "$work/feed" "$feed_dest"
fi
if [ "$kind" = apk ]; then
    if [ "$updating" = 1 ]; then
        package_command add --upgrade --simulate "$archive" ||
            fail 'APK preflight could not resolve the package; check missing dependencies or conflicts and retry'
    else
        package_command add --simulate "$archive" ||
            fail 'APK preflight could not resolve the package; check missing dependencies or conflicts and retry'
    fi
elif [ "$stock_opkg" = 1 ]; then
    refresh_stock_opkg_index
    if [ "$migrate" = 1 ]; then
        # A dry-run checks file clashes against the raw installation.
        # --noaction prevents package scripts and status writes;
        # --force-overwrite lets the existing raw files bypass clash detection.
        mkdir "$work/opkg-preflight"
        (cd "$work/opkg-preflight" &&
            package_command --noaction --force-overwrite install "$package") ||
            fail 'dependency error: opkg preflight could not resolve the package; check missing dependencies or repository state, then retry'
    else
        package_command --noaction install "$package" ||
            fail 'dependency error: opkg preflight could not resolve the package; check missing dependencies or repository state, then retry'
    fi
fi

validate_config() {
    validate_binary=$binary
    [ -z "$candidate" ] || validate_binary=$candidate
    planned_firewall=$(config_plan "$validate_binary" "$config") ||
        fail 'the requested package rejected the retained configuration'
    if [ "$planned_firewall" = nftables ]; then
        [ "$platform" = openwrt ] || fail 'native nftables requires OpenWrt firewall4'
        "$validate_binary" -check-nft -config "$config" >/dev/null 2>&1 ||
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
    validate_config
    if [ "$stock_opkg" = 1 ]; then verify_stock_opkg_candidate; fi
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
    for retained in token prefs raw_only; do
        case "$retained" in
            token) retained_path=$token_file; retained_rel=etc/keenproxy/token; backup_name=token ;;
            prefs) retained_path=$prefs_file; retained_rel=$prefs_rel; backup_name=prefs ;;
            raw_only) retained_path=$raw_only; retained_rel="$share_path/raw-only"; backup_name=raw-only ;;
        esac
        if exists "$retained_path"; then
            regular "$retained_path" && safe_path "$retained_rel" ||
                fail "unsafe retained $retained path: $retained_path"
            cp -p "$retained_path" "$work/$backup_name.backup" ||
                fail "cannot back up retained $retained: $retained_path"
            eval "${retained}_saved=1"
        else
            eval "${retained}_saved=absent"
        fi
    done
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
# Stock opkg resolves again under its own lock. Recheck after any service
# stop/raw file move and immediately before install_attempted so cache or
# candidate changes abort before package installation.
if [ "$stock_opkg" = 1 ]; then
    verify_stock_opkg_candidate
fi

install_attempted=1
if [ "$kind" = apk ]; then
    if [ "$updating" = 1 ]; then
        package_command add --upgrade "$archive" ||
            fail 'APK installation failed; check the package-manager output and prerequisites before retrying'
    else
        package_command add "$archive" ||
            fail 'APK installation failed; check the package-manager output and prerequisites before retrying'
    fi
elif [ "$stock_opkg" = 1 ]; then
    package_command install "$package" ||
        fail 'opkg installation failed; check the package-manager output and prerequisites before retrying'
fi
installed_version=$(db_version "$package") || fail 'dependency error: cannot verify installed package; retry when the package manager is available'
if [ "$stock_opkg" = 1 ] && [ "$migrate" = 1 ] && [ "$installed_version" != "$pkg_version" ]; then
    newer_tag="v${installed_version%-1}"
    [ "${newer_tag#v}-1" = "$installed_version" ] && valid_tag "$newer_tag" &&
        tag_newer "$newer_tag" "$tag" ||
        fail 'integrity error: opkg selected an unsupported or older release during migration'
    # Stock opkg resolves again under its own lock. Verify the actual newer
    # result against both the pinned signed tagged release and the canonical
    # cache before starting it. This is not a pre-hook source guarantee.
    tag=$newer_tag
    pkg_version=$installed_version
    base="$release_page/download/$tag"
    newer_index="$work/installed-release"
    mkdir -p "$newer_index"
    if [ "$platform" = openwrt ]; then mkdir -p "$newer_index/extracted"; fi
    fetch "$base/Packages.gz" "$newer_index/Packages.gz"
    gzip -dc "$newer_index/Packages.gz" > "$newer_index/Packages" ||
        fail 'integrity error: invalid opkg index for the installed release'
    if [ "$platform" = entware ]; then
        fetch "$base/Packages.rsa" "$newer_index/Packages.rsa"
        openssl dgst -sha256 -verify "$work/$keyname" -signature "$newer_index/Packages.rsa" "$newer_index/Packages" ||
            fail 'integrity error: Entware index signature verification failed for the installed release'
    else
        fetch "$base/Packages.sig" "$newer_index/Packages.sig"
        usign -V -p "$work/$keyname" -x "$newer_index/Packages.sig" -m "$newer_index/Packages" ||
            fail 'integrity error: OpenWrt index signature verification failed for the installed release'
    fi
    verify_stock_opkg_candidate "$newer_index"
    if [ "$platform" = openwrt ]; then
        stage_opkg_ipk "$newer_index"
        validate_candidate_payload
    fi
fi
if [ "$platform" = entware ]; then
    [ "$installed_version" = "$pkg_version" ] &&
        regular "$owner" && [ "$(cat "$owner")" = "$package" ] &&
        regular "$record" && [ "$(release_field current "$record")" = "$tag" ] &&
        [ "$(release_field variant "$record")" = "$variant" ] &&
        regular "$binary" && [ -x "$binary" ] &&
        regular "$service" && [ -x "$service" ] && grep -Fxq "$marker" "$service" ||
        fail 'requested package was not activated; inspect the package-manager output'
else
    [ "$installed_version" = "$pkg_version" ] &&
        regular "$owner" && [ "$(cat "$owner")" = "$package" ] &&
        regular "$record" && [ "$(release_field current "$record")" = "$tag" ] &&
        [ "$(release_field variant "$record")" = "$variant" ] &&
        regular "$binary" && [ -x "$binary" ] && cmp -s "$candidate" "$binary" &&
        regular "$service" && [ -x "$service" ] && cmp -s "$candidate_service" "$service" ||
        fail 'requested package was not activated; inspect the package-manager output'
fi
if [ "$migrate" = 1 ]; then
    regular "$config" && cmp -s "$work/config.backup" "$config" || fail 'package changed the retained configuration'
    verify_retained || fail 'package changed retained settings, preferences, or the raw-only marker'
    if [ "$stock_opkg" = 1 ]; then validate_config; fi
    restore_autostart || fail 'could not preserve service autostart'
    if [ "$restart_old" = 1 ]; then
        new_started=1
        service_action start && routing_ready "$planned_firewall" || fail 'package service did not restore routing'
    else
        if service_action check; then fail 'migration started a stopped service'; fi
    fi
fi
if [ "$updating" = 1 ]; then
    if [ "$platform" = entware ] || [ "$was_running" = 1 ]; then validate_config; fi
    if [ "$was_running" = 1 ]; then
        service_action check && routing_ready "$planned_firewall" || fail 'package update did not restore routing'
    else
        if service_action check; then fail 'package update started a stopped service'; fi
    fi
    check_lifecycle_guard
elif [ "$migrate" = 0 ]; then
    if [ "$platform" = entware ]; then validate_config; fi
    service_action check || fail 'new package service did not start'
fi
# Activation is committed even if the remaining forwarding guard cannot be removed.
complete=1
release_forwarding || fail 'package installed, but could not release the forwarding guard'
)
