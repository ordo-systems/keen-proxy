# Included after the package, platform and hook constants in each maintainer script.
set -eu
umask 022

root=${PKG_ROOT:-/}
root=${root%/}
if [ "$platform" = entware ]; then
    prefix=$root/opt
    binary=$prefix/bin/keenproxy
    controller=$prefix/etc/init.d/S99keenproxy
    share=$prefix/share/keenproxy
    firewall=$prefix/sbin
else
    prefix=$root
    binary=$prefix/usr/bin/keenproxy
    controller=$prefix/etc/init.d/keenproxy
    share=$prefix/usr/share/keenproxy
    firewall=$prefix/usr/sbin
fi
config=$prefix/etc/keenproxy/config.yaml
record=$share/release
owner=$share/package-owner
marker=$share/migration-in-progress
upgrade=$share/.package-upgrade
state=$root/var/run/keenproxy
files="$binary $controller $record $owner"
held4=0 held6=0

fail() {
    printf 'KeenProxy package: %s\n' "$*" >&2
    if [ "$hook" = apk-activate ] && [ -z "${transaction:-}" ]; then inactive_notice; fi
    exit 1
}
inactive_notice() {
    printf '%s\n' 'New APK files were not activated; APK may still list the new version as installed.' >&2
}
present() { [ -e "$1" ] || [ -L "$1" ]; }
regular() { [ -f "$1" ] && [ ! -L "$1" ]; }
owned() { regular "$owner" && [ "$(cat "$owner")" = "$package" ]; }

root_protected() {
    [ ! -L "$1" ] || return 1
    if attributes=$(stat -c '%u %a' "$1" 2>/dev/null); then
        case "$attributes" in '0 '*) mode=${attributes#* } ;; *) return 1 ;; esac
        case "$mode" in ''|*[!0-7]*|?????*) return 1 ;; esac
        mode=0$mode
    else
        # Entware BusyBox may only provide terse output with a hex file mode.
        attributes=$(stat -t "$1" 2>/dev/null) || return 1
        case "$attributes" in "$1 "*) ;; *) return 1 ;; esac
        mode=$(printf '%s\n' "${attributes#"$1 "}" | awk '
            NR == 1 && NF == 14 && $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ &&
                $3 ~ /^[48][[:xdigit:]][[:xdigit:]][[:xdigit:]]$/ && $4 ~ /^0$/ { mode = $3 }
            END { if (NR != 1 || mode == "") exit 1; print mode }
        ') || return 1
        mode=0x$mode
    fi
    [ "$((mode & 022))" -eq 0 ]
}

protected_line() (
    regular "$1" && root_protected "$1" || exit 1
    { IFS= read -r value && ! IFS= read -r extra && [ -z "$extra" ]; } < "$1" || exit 1
    printf '%s\n' "$value"
)

live_ancestor() {
    case "$1" in ''|*[!0-9]*|0*|1) return 1 ;; esac
    ancestor=$$
    while [ "$ancestor" -gt 1 ]; do
        ancestor=$(awk '$1 == "PPid:" {print $2; exit}' "/proc/$ancestor/status" 2>/dev/null) || return 1
        case "$ancestor" in ''|*[!0-9]*) return 1 ;; esac
        if [ "$ancestor" = "$1" ] && [ -r "/proc/$ancestor/status" ]; then return 0; fi
    done
    return 1
}

valid_migration() {
    work=$(protected_line "$marker") || return 1
    case "$work" in "$share"/keenproxy-package.*) ;; *) return 1 ;; esac
    case "${work#"$share"/keenproxy-package.}" in ''|*[!0-9A-Za-z]*) return 1 ;; esac
    for dir in "$work" "$state" "$state/action.lock"; do
        [ -d "$dir" ] && root_protected "$dir" || return 1
    done
    [ "$(protected_line "$state/action.lock/owner")" = "$work" ] || return 1
    installer_pid=$(protected_line "$work/installer.pid") || return 1
    live_ancestor "$installer_pid"
}

# APK may strip environment variables. Only a protected marker from the
# still-running lock owner can suppress runtime hooks, including rollback.
migration=0
if present "$share"; then
    [ -d "$share" ] && root_protected "$share" || fail "unsafe package state directory: $share"
fi
if present "$marker" || [ "${KEENPROXY_PACKAGE_MIGRATION:-0}" = 1 ]; then
    valid_migration || fail "unsafe or stale installer migration marker: $marker; recover the installer transaction first"
    migration=1
fi
runtime=0
if [ "$migration" = 0 ] && [ -z "$root${IPKG_INSTROOT:-}" ]; then runtime=1; fi

guard_install() {
    for path in $files; do
        if present "$path"; then
            regular "$path" && owned ||
                fail "refusing to replace unmanaged file: $path"
        fi
    done
}

service_action() {
    if [ "$platform" = entware ]; then
        case "$1" in
            enable|disable) return 0 ;;
            running) set -- check ;;
        esac
        sh "$controller" "$1"
    else
        sh "$root/etc/rc.common" "$controller" "$1"
    fi
}

ensure_config() {
    present "$config" && return 0
    [ ! -L "${config%/*}" ] || return 1
    mkdir -p -m 700 "${config%/*}" || return 1
    (
        umask 077
        set -C
        if [ "$platform" = openwrt ]; then
            printf 'schema_version: 1\napi:\n  token_file: /etc/keenproxy/token\nlan:\n  interface: br-lan\n' > "$config"
        else
            printf 'schema_version: 1\n' > "$config"
        fi
    )
}

firewall_backend() {
    case "$1" in
        *' (nf_tables)') printf 'nft\n' ;;
        *' (legacy)') printf 'legacy\n' ;;
        *' v'[0-9]*)
            case "${1##* v}" in *[!0-9.]*) return 1 ;; esac
            printf 'legacy\n' ;;
        *) return 1 ;;
    esac
}

runtime_tools() {
    table_tool=$firewall/iptables
    restore_tool=$firewall/iptables-restore
    [ -x "$table_tool" ] && [ -x "$restore_tool" ] ||
        fail "install compatible $platform iptables and iptables-restore in $firewall before retrying"
    version=$("$table_tool" --version 2>/dev/null) && backend=$(firewall_backend "$version") ||
        fail "could not identify the $platform iptables backend; repair the installed firewall tools"
    restore_status=0
    version=$(LC_ALL=C "$restore_tool" --version </dev/null 2>&1) || restore_status=$?
    unsupported_option="unrecognized option '--version'"
    case "$restore_status:$version" in
        [01]:"$restore_tool: $unsupported_option"|[01]:"iptables-restore: $unsupported_option")
            # Older Entware xtables-multi can return success for this option error.
            [ "$platform" = entware ] && [ "$backend" = legacy ] &&
                table_target=$(readlink -f "$table_tool") && [ "${table_target##*/}" = xtables-multi ] &&
                [ "$(readlink -f "$restore_tool")" = "$table_target" ] ||
                fail 'could not identify the iptables-restore backend; repair the installed firewall tools' ;;
        '0:iptables-restore v'[0-9]*)
            # The combined output must be a version line, not a backend-looking error.
            restore_release=${version#iptables-restore v}
            case "$restore_release" in
                *' (legacy)'|*' (nf_tables)') restore_release=${restore_release% *} ;;
            esac
            case "$restore_release" in
                *[!0-9.]*) fail 'could not identify the iptables-restore backend; repair the installed firewall tools' ;;
            esac
            [ "$(firewall_backend "$version")" = "$backend" ] ||
                fail 'iptables and iptables-restore use different or unknown backends; repair the installed firewall tools' ;;
        *) fail 'could not identify the iptables-restore backend; repair the installed firewall tools' ;;
    esac
    "$table_tool" -w -t nat -S >/dev/null 2>&1 &&
        printf '*nat\nCOMMIT\n' | "$restore_tool" --noflush --test >/dev/null 2>&1 ||
        fail 'iptables NAT or iptables-restore test failed; check the current backend and the firmware firewall modules'
}

candidate_plan() {
    # Do not log or persist the dry-run output: older binaries can print secrets.
    { "$1" -dry-run -config "$config" 2>/dev/null && printf '\n# KeenProxy validation complete\n'; } |
        awk -v allow_unknown="${2:-}" '
            $0 == "# nft -f -" { nft = 1 }
            nft { next }
            $0 == "# jumps" { jumps = 1; next }
            jumps && /^iptables[[:space:]].*[[:space:]]-j[[:space:]]+KEENPROXY_UDP[[:space:]]*$/ { udp = 1 }
            END {
                if ($0 != "# KeenProxy validation complete") exit 1
                if (nft) print "nftables"
                else if (udp) print "iptables-tproxy"
                else if (jumps) print "iptables"
                else if (allow_unknown) print "unknown"
                else exit 1
            }'
}

check_candidate_nft() {
    [ "$2" != nftables ] || {
        [ "$platform" = openwrt ] && "$1" -check-nft -config "$config" >/dev/null 2>&1
    }
}

guard_rule() {
    "$firewall/$1" -w -t filter "$2" FORWARD -m comment --comment keenproxy-release-guard -j DROP
}

guard_warning() {
    printf '%s\n' 'A forwarding guard may remain active. Recover the service from the LAN; verify active routing before clearing the guard.' >&2
}

remove_guard() {
    delete_status=0
    delete_error=$(LC_ALL=C guard_rule "$1" -D 2>&1) || delete_status=$?
    if [ "$delete_status" = 0 ]; then return 0; fi
    reason='could not verify that the rule is absent'
    if rules=$("$firewall/$1" -w -t filter -S FORWARD); then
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
    printf 'KeenProxy package: could not release %s forwarding guard: %s\n' "$1" "$reason" >&2
    if [ -n "$delete_error" ]; then printf '%s\n' "$delete_error" >&2; fi
    return 1
}

release_forwarding() {
    if [ "$held6" = 1 ]; then remove_guard ip6tables || return 1; held6=0; fi
    if [ "$held4" = 1 ]; then remove_guard iptables || return 1; held4=0; fi
}

hold_forwarding() {
    [ -x "$firewall/iptables" ] || fail 'iptables is required to guard a running upgrade'
    if [ "$platform" = openwrt ]; then
        command -v uci >/dev/null && command -v nft >/dev/null ||
            fail 'uci and nft are required to check for OpenWrt flow offloading'
        for option in flow_offloading flow_offloading_hw; do
            case "$(uci -q get "firewall.@defaults[0].$option" 2>/dev/null || :)" in
                1|on|true|yes) fail 'disable OpenWrt flow offloading before upgrading' ;;
            esac
        done
        if nft list flowtable inet fw4 ft >/dev/null 2>&1; then
            fail 'reload the OpenWrt firewall with flow offloading disabled before upgrading'
        fi
    fi
    for family in iptables ip6tables; do
        if [ -x "$firewall/$family" ] && guard_rule "$family" -C >/dev/null 2>&1; then
            guard_warning
            fail 'an existing forwarding guard must be recovered before upgrading again'
        fi
    done
    for control in /proc/sys/net/ipv6/conf/*/forwarding; do
        if [ -r "$control" ] && [ "$(cat "$control")" = 1 ]; then
            guard_rule ip6tables -I || fail 'could not guard IPv6 forwarding; service left unchanged'
            held6=1
            break
        fi
    done
    if ! guard_rule iptables -I; then
        release_forwarding || guard_warning
        fail 'could not guard IPv4 forwarding; service left unchanged'
    fi
    held4=1
}

routing_ready() {
    attempts=5
    while [ "$attempts" -gt 0 ]; do
        if regular "$state/startup-state"; then
            case "$(cat "$state/startup-state")" in 'management-only '*) return 1 ;; esac
        fi
        if [ "$1" = nftables ]; then
            "$binary" -verify-nft -config "$config" >/dev/null 2>&1 && return 0
        elif "$firewall/iptables" -w -t nat -C PREROUTING -j KEENPROXY_DNS >/dev/null 2>&1 &&
            "$firewall/iptables" -w -t nat -C PREROUTING -j KEENPROXY_TCP >/dev/null 2>&1; then
            if [ "$1" = iptables ] ||
                "$firewall/iptables" -w -t mangle -C PREROUTING -j KEENPROXY_UDP >/dev/null 2>&1; then
                return 0
            fi
        fi
        attempts=$((attempts - 1))
        [ "$attempts" = 0 ] || sleep 1
    done
    return 1
}

ipk_preinst() {
    guard_install
    path=$share/keenproxy-notices.tar.gz
    if present "$path"; then regular "$path" && owned || fail "refusing to replace unmanaged file: $path"; fi
    [ "$runtime" = 1 ] || return 0
    # opkg configures newly pulled firewall dependencies after preinst. On a
    # fresh OpenWrt install, postinst checks them before starting the service.
    if [ "$platform" = openwrt ] && ! owned && ! present "$upgrade"; then return 0; fi
    runtime_tools
    owned || return 0
    if present "$upgrade"; then regular "$upgrade" || fail "unsafe upgrade state: $upgrade"; fi
    if service_action running; then
        hold_forwarding
        if ! printf 'start %s %s\n' "$held4" "$held6" > "$upgrade"; then
            release_forwarding || guard_warning
            fail 'could not record the guarded upgrade; service left unchanged'
        fi
        if ! service_action stop; then guard_warning; fail 'could not stop the old service'; fi
    elif ! present "$upgrade"; then
        printf 'stopped 0 0\n' > "$upgrade"
    fi
}

ipk_postinst() {
    [ "$runtime" = 1 ] || return 0
    runtime_tools
    retained_config=0
    if present "$config"; then retained_config=1; fi
    ensure_config || fail 'could not create the starter configuration'
    if present "$upgrade"; then
        regular "$upgrade" || fail "unsafe upgrade state: $upgrade"
        read -r action held4 held6 extra < "$upgrade" || fail 'could not read upgrade state'
        case "$action:$held4:$held6:$extra" in
            start:1:[01]:)
                if ! plan=$(candidate_plan "$binary"); then
                    guard_warning
                    fail 'could not verify the installed firewall plan; retry opkg configure from the LAN'
                fi
                if ! check_candidate_nft "$binary" "$plan"; then
                    guard_warning
                    fail 'native nftables preflight failed; retry opkg configure from the LAN'
                fi
                if ! service_action start; then guard_warning; fail 'could not restart the service; retry opkg configure from the LAN'; fi
                if ! routing_ready "$plan"; then guard_warning; fail 'interception did not recover; retry opkg configure from the LAN'; fi
                if ! release_forwarding; then guard_warning; fail 'could not release the forwarding guard'; fi ;;
            stopped:0:0:) ;;
            *) fail 'invalid upgrade state' ;;
        esac
        rm -f "$upgrade"
    else
        plan=
        if [ "$platform" = openwrt ] && [ "$retained_config" = 1 ]; then
            plan=$(candidate_plan "$binary" allow_unknown) || fail 'could not verify the installed firewall plan'
            check_candidate_nft "$binary" "$plan" || fail 'native nftables preflight failed'
        fi
        service_action start || fail 'could not start the service'
        if [ "$plan" = nftables ] && ! routing_ready "$plan"; then
            service_action stop || fail 'native nftables interception is not active and the new service could not be stopped'
            fail 'native nftables interception is not active; retry opkg configure from the LAN'
        fi
        service_action enable || fail 'could not enable the service'
    fi
}

ipk_prerm() {
    [ "$runtime" = 1 ] && [ "${1:-}" = remove ] || return 0
    if present "$upgrade"; then
        guard_warning
        fail 'finish the pending upgrade with opkg configure before removing the package'
    fi
    owned && regular "$controller" || fail 'will not run an unmanaged controller'
    service_action stop || fail 'could not stop the service'
    service_action disable || fail 'could not disable the service'
    rm -f "$upgrade"
}

# Match the active APK, not the staged version: staged files may already
# belong to a newer version that failed activation.
apk_active() {
    owned && regular "$record" && regular "$binary" && regular "$controller" &&
        (
            set -- $(sha256sum "$binary")
            grep -Fxq "binary_sha256 $1" "$record" || exit 1
            set -- $(sha256sum "$controller")
            grep -Fxq "controller_sha256 $1" "$record"
        )
}

activation_cleanup() {
    result=$?
    trap - EXIT HUP INT TERM
    set +e
    recovered=1
    if [ "$result" -ne 0 ]; then
        if [ "$new_started" = 1 ]; then service_action stop || recovered=0; fi
        if [ "$enable_attempted" = 1 ]; then service_action disable || recovered=0; fi
        if [ "$swapping" = 1 ]; then
            for path in $files; do
                # The adjacent temp name disappears at the instant of replacement.
                [ ! -e "$path.$id.new" ] || continue
                if [ -f "$path.$id.old" ]; then
                    mv -f "$path.$id.old" "$path" || recovered=0
                else
                    rm -f "$path" || recovered=0
                fi
            done
        fi
        if [ "$stopped" = 1 ]; then
            old_plan=$(candidate_plan "$binary") || old_plan=
            service_action start || recovered=0
        fi
    fi
    for path in $files; do
        rm -f "$path.$id.new"
        if [ "$recovered" = 1 ]; then rm -f "$path.$id.old"; fi
    done
    rmdir "$transaction"
    if [ "$held4$held6" != 00 ]; then
        if [ "$result" = 0 ] ||
            { [ "$recovered" = 1 ] && [ "$stopped" = 1 ] && [ -n "$old_plan" ] && routing_ready "$old_plan"; }; then
            if ! release_forwarding; then
                guard_warning
                printf '%s\n' 'KeenProxy package: could not release the forwarding guard' >&2
                if [ "$result" -ne 0 ]; then inactive_notice; fi
                exit 1
            fi
        else
            guard_warning
        fi
    fi
    if [ "$recovered" = 0 ]; then
        printf '%s\n' 'KeenProxy package: service recovery did not complete; inspect the active files and backups' >&2
    fi
    if [ "$result" -ne 0 ]; then inactive_notice; fi
    exit "$result"
}

apk_activate() {
    guard_install
    prior=0 start=1 new_plan=
    stage=$prefix/usr/share/keenproxy-package/$package
    candidate=$stage/usr/bin/keenproxy
    if owned; then
        apk_active || fail 'refusing to replace modified live files'
        prior=1 start=0
    fi
    if [ "$runtime" = 1 ]; then
        runtime_tools
        retained_config=0
        if present "$config"; then retained_config=1; fi
        ensure_config || fail 'could not create the starter configuration'
        if [ "$prior" = 1 ] && service_action running; then
            start=1
            new_plan=$(candidate_plan "$candidate") || fail 'could not verify the staged firewall plan before stopping the service'
        elif [ "$prior" = 0 ] && [ "$retained_config" = 1 ]; then
            new_plan=$(candidate_plan "$candidate" allow_unknown) || fail 'could not verify the staged firewall plan'
        fi
        check_candidate_nft "$candidate" "$new_plan" || fail 'native nftables preflight failed'
    fi
    mkdir -p "$share" || fail 'could not create the package state directory'
    transaction=$(mktemp -d "$share/.activate.XXXXXXXX") || fail 'could not stage the activation'
    id=${transaction##*/}
    swapping=0 stopped=0 new_started=0 enable_attempted=0
    trap activation_cleanup EXIT
    trap 'exit 1' HUP INT TERM
    for path in $files; do
        cp -p "$stage/${path#"$prefix/"}" "$path.$id.new"
        if present "$path"; then ln "$path" "$path.$id.old"; fi
    done
    if [ "$runtime" = 1 ] && [ "$prior" = 1 ] && [ "$start" = 1 ]; then
        hold_forwarding
        stopped=1
        service_action stop || fail 'could not stop the old service'
        # A concurrent Apply may have saved a different plan before shutdown.
        new_plan=$(candidate_plan "$candidate") || fail 'could not verify the staged firewall plan after stopping the service'
        check_candidate_nft "$candidate" "$new_plan" || fail 'native nftables preflight failed after stopping the service'
    fi
    swapping=1
    for path in $files; do mv -f "$path.$id.new" "$path"; done
    if [ "$runtime" = 1 ]; then
        if [ "$start" = 1 ]; then
            new_started=1
            service_action start || fail 'could not start the new service'
            if [ "$stopped" = 1 ] || [ "$new_plan" = nftables ]; then
                routing_ready "$new_plan" || fail 'new service did not restore interception'
            fi
        fi
        if [ "$prior" = 0 ]; then
            enable_attempted=1
            service_action enable || fail 'could not enable the service'
        fi
    fi
}

apk_remove() {
    # A rejected first activation leaves no owned paths to remove.
    owned || return 0
    apk_active || fail 'refusing to remove modified live files'
    if [ "$runtime" = 1 ]; then
        service_action stop || fail 'could not stop the service; leaving active files intact'
        service_action disable || fail 'could not disable the service; leaving active files intact'
    fi
    rm -f "$binary" "$controller" "$record" "$owner"
}

case "$hook" in
    ipk-preinst) ipk_preinst ;;
    ipk-postinst) ipk_postinst ;;
    ipk-prerm) ipk_prerm "$@" ;;
    apk-activate) apk_activate ;;
    apk-remove) apk_remove ;;
esac
