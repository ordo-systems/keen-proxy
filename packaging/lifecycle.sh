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
install_marker=$share/package-install-in-progress
upgrade=$share/.package-upgrade
state=$root/var/run/keenproxy
installer_lock=$prefix/var/lock/keenproxy-install.lock
files="$binary $controller $record $owner"
held4=0 held6=0
marker_owned=0 marker_new=0 recovery_done=0 parent_transaction=0 orphan_marker=0 hook_work=
recovery_active=0 suppress_inactive=0
guard_setup_unresolved=0 guard_setup_warned=0

fail() {
    printf 'KeenProxy package: %s\n' "$*" >&2
    if [ "$hook" = apk-activate ] && [ -z "${transaction:-}" ] && [ "$suppress_inactive" = 0 ]; then
        inactive_notice
    fi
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

valid_transaction_work() {
    work=$1
    case "$work" in "$share"/keenproxy-package.*) ;; *) return 1 ;; esac
    case "${work#"$share"/keenproxy-package.}" in ''|*[!0-9A-Za-z]*) return 1 ;; esac
    [ -d "$work" ] && root_protected "$work"
}

# Recognize a transaction marker created by an earlier package hook attempt
# so that opkg configure/apk fix can finish recovery. An installer-owned
# marker is validated against its live installer when that PID is available.
validate_install_transaction() {
    marker_work=$(protected_line "$install_marker") || return 1
    valid_transaction_work "$marker_work" || return 1
    if present "$marker_work/hook"; then
        [ "$(protected_line "$marker_work/hook")" = package-hook ] || return 1
        hook_work=$marker_work
        marker_owned=1
        return 0
    fi
    if present "$marker_work/installer.pid"; then
        regular "$marker_work/installer.pid" && root_protected "$marker_work/installer.pid" || return 1
        installer_pid=$(protected_line "$marker_work/installer.pid") || return 1
        case "$installer_pid" in ''|*[!0-9]*|0*|1) return 1 ;; esac
        if live_ancestor "$installer_pid"; then
            parent_transaction=1
            return 0
        fi
        # A locked transaction requires a live ancestor installer PID.
        if present "$installer_lock"; then return 1; fi
        # No installer holds the lock: recover a marker from a stopped installer.
        orphan_marker=1
        return 0
    fi
    # A marker with the lock but no protected installer PID is not sufficient.
    if present "$installer_lock"; then return 1; fi
    # Legacy marker from an installer that did not record its PID.
    orphan_marker=1
}

ensure_share_dir() {
    if present "$share"; then
        [ -d "$share" ] && root_protected "$share" || fail "unsafe package state directory: $share"
    else
        mkdir -p -m 755 "$share" || fail "could not create package state directory: $share"
        [ -d "$share" ] && root_protected "$share" || fail "unsafe package state directory: $share"
    fi
}

remove_hook_transaction() {
    [ "$marker_owned" = 1 ] || return 0
    rm -f "$install_marker" || return 1
    case "$hook_work" in
        "$share"/keenproxy-package.*) ;;
        *) return 1 ;;
    esac
    if [ -d "$hook_work" ] && [ ! -L "$hook_work" ]; then
        rm -f "$hook_work/package-install-in-progress" "$hook_work/preinst-stage" "$hook_work/hook" || return 1
        rmdir "$hook_work" || return 1
    fi
    marker_owned=0 marker_new=0 hook_work=
}

# Concise stage evidence inside the existing protected hook work directory.
# IPK postinst uses it to distinguish a completed normal preinst from an
# interrupted or legacy marker.
record_preinst_stage() {
    [ "$marker_owned" = 1 ] || return 0
    [ -n "$hook_work" ] || return 1
    case "$hook_work" in "$share"/keenproxy-package.*) ;; *) return 1 ;; esac
    [ -d "$hook_work" ] && root_protected "$hook_work" || return 1
    (
        umask 077
        printf '%s\n' "$1" > "$hook_work/preinst-stage"
    ) || return 1
    root_protected "$hook_work/preinst-stage"
}

valid_preinst_stage() {
    [ "$orphan_marker" = 0 ] || return 1
    [ "$marker_owned" = 1 ] || return 1
    [ -n "$hook_work" ] || return 1
    case "$hook_work" in "$share"/keenproxy-package.*) ;; *) return 1 ;; esac
    [ -d "$hook_work" ] && root_protected "$hook_work" || return 1
    preinst_stage_value=$(protected_line "$hook_work/preinst-stage") || return 1
    [ "$preinst_stage_value" = "$1" ]
}

# Remove stale stage evidence from an adopted hook transaction before a new
# preinst attempt can change guard/service/state. Never delete a foreign or
# unprotected path; an invalidation failure is fatal.
invalidate_preinst_stage() {
    [ "$marker_owned" = 1 ] || return 0
    [ "$marker_new" = 0 ] || return 0
    [ -n "$hook_work" ] || return 1
    case "$hook_work" in "$share"/keenproxy-package.*) ;; *) return 1 ;; esac
    [ -d "$hook_work" ] && root_protected "$hook_work" || return 1
    preinst_stage_path=$hook_work/preinst-stage
    if present "$preinst_stage_path"; then
        regular "$preinst_stage_path" && root_protected "$preinst_stage_path" || return 1
        rm -f "$preinst_stage_path" || return 1
        ! present "$preinst_stage_path" || return 1
    fi
    return 0
}

# A stopped installer keeps its recovery directory, but a later successful
# package operation resolves the transaction and must clear the pending marker.
remove_orphan_transaction() {
    [ "$orphan_marker" = 1 ] || return 0
    rm -f "$install_marker" || return 1
    orphan_marker=0
}

finish_transaction_marker() {
    if [ "$marker_owned" = 1 ]; then remove_hook_transaction; return; fi
    remove_orphan_transaction
}

# Direct package-manager operations do not pass through the installer's lock.
# Publish the same marker the installer and updater use, then re-check the
# installer lock so a concurrent CLI transaction cannot interleave writes.
begin_hook_transaction() {
    if [ "$parent_transaction" = 1 ]; then return 0; fi
    if present "$installer_lock"; then
        fail 'installer lock is in use; retry after the active installer finishes'
    fi
    if [ "$marker_owned" = 1 ] || [ "$orphan_marker" = 1 ]; then return 0; fi
    ensure_share_dir
    hook_current=$(mktemp -d "$share/keenproxy-package.XXXXXX") ||
        fail 'could not reserve package transaction state'
    if ! (
        umask 077
        printf 'package-hook\n' > "$hook_current/hook" &&
            printf '%s\n' "$hook_current" > "$hook_current/package-install-in-progress"
    ); then
        rm -rf "$hook_current"
        fail 'could not write package transaction marker'
    fi
    if ! ln "$hook_current/package-install-in-progress" "$install_marker"; then
        rm -rf "$hook_current"
        fail 'another package transaction is active; retry after it finishes'
    fi
    hook_work=$hook_current
    marker_owned=1 marker_new=1
    if present "$installer_lock"; then
        remove_hook_transaction || :
        fail 'installer lock is in use; retry after the active installer finishes'
    fi
}

# Replace the upgrade state atomically from the same directory so a failed
# write cannot leave a partial state file that recovery would misread.
publish_upgrade_state() {
    publish_tmp=$(mktemp "$share/.package-upgrade.XXXXXX") || return 1
    if ! (umask 077; printf '%s %s %s\n' "$1" "$2" "$3" > "$publish_tmp"); then
        rm -f "$publish_tmp"
        return 1
    fi
    if ! mv -f "$publish_tmp" "$upgrade"; then
        rm -f "$publish_tmp"
        return 1
    fi
    return 0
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
if present "$install_marker"; then
    validate_install_transaction ||
        fail "unsafe or stale package installer transaction marker: $install_marker; recover the package transaction first"
fi
if present "$installer_lock" && [ "$migration" = 0 ] && [ "$parent_transaction" = 0 ]; then
    fail 'installer lock is in use; retry after the active installer finishes'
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

mark_guard_setup_unresolved() {
    guard_setup_unresolved=1
    if [ "$guard_setup_warned" = 0 ]; then
        guard_warning
        guard_setup_warned=1
    fi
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
    if [ ! -x "$firewall/iptables" ]; then
        handle_guard_setup_failure
        fail 'iptables is required to guard a running upgrade'
    fi
    if [ "$platform" = openwrt ]; then
        if ! command -v uci >/dev/null || ! command -v nft >/dev/null; then
            handle_guard_setup_failure
            fail 'uci and nft are required to check for OpenWrt flow offloading'
        fi
        for option in flow_offloading flow_offloading_hw; do
            case "$(uci -q get "firewall.@defaults[0].$option" 2>/dev/null || :)" in
                1|on|true|yes)
                    handle_guard_setup_failure
                    fail 'disable OpenWrt flow offloading before upgrading' ;;
            esac
        done
        if nft list flowtable inet fw4 ft >/dev/null 2>&1; then
            handle_guard_setup_failure
            fail 'reload the OpenWrt firewall with flow offloading disabled before upgrading'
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
    # uncertain transaction. Keep the new marker instead of adding a guard.
    for family in iptables ip6tables; do
        if [ "$family" = ip6tables ] && [ ! -x "$firewall/ip6tables" ]; then
            if [ "$ipv6_forwarding" = 1 ]; then
                mark_guard_setup_unresolved
                fail 'could not guard IPv6 forwarding; service left unchanged'
            fi
            continue
        fi
        family_probe=0
        guard_family_state "$family" || family_probe=$?
        case "$family_probe" in
            0)
                mark_guard_setup_unresolved
                fail 'an existing forwarding guard must be recovered before upgrading again' ;;
            1) ;;
            *)
                mark_guard_setup_unresolved
                fail "could not verify the $family forwarding guard; repair the firewall tools before upgrading" ;;
        esac
    done
    if [ "$ipv6_forwarding" = 1 ]; then
        # Mark unresolved before insertion so a signal before held6 is
        # recorded cannot discard a newly created APK marker.
        guard_setup_unresolved=1
        if ! guard_rule ip6tables -I; then
            if guard_family_confirmed_absent ip6tables; then
                handle_guard_setup_failure
            else
                mark_guard_setup_unresolved
            fi
            fail 'could not guard IPv6 forwarding; service left unchanged'
        fi
        held6=1
        guard_setup_unresolved=0
    fi
    guard_setup_unresolved=1
    if ! guard_rule iptables -I; then
        if forwarding_guard_confirmed_absent; then
            handle_guard_setup_failure
        else
            mark_guard_setup_unresolved
        fi
        fail 'could not guard IPv4 forwarding; service left unchanged'
    fi
    held4=1
    guard_setup_unresolved=0
}

# Remove a hook-created IPK preinst transaction marker only when this run
# created it and the failed preinst left no pending upgrade state or guard.
# APK activation keeps its own trap cleanup.
clear_clean_preinst_marker() {
    [ "$hook" = ipk-preinst ] || return 0
    [ "$marker_new" = 1 ] || return 0
    [ "$held4$held6" = 00 ] || return 0
    if present "$upgrade"; then return 0; fi
    if ! finish_transaction_marker; then
        printf '%s\n' 'KeenProxy package: could not clear the package transaction marker' >&2
    fi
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
    if [ "$marker_owned" = 1 ] && [ "$marker_new" = 0 ]; then
        invalidate_preinst_stage || fail 'could not invalidate the package transaction stage'
    fi
    # A retry must not consume an adopted hook/orphan transaction while a
    # previous forwarding guard is still active. Newly created markers and
    # installer/migration-owned transactions are handled by their own paths.
    if [ "$parent_transaction" = 0 ] && [ "$migration" = 0 ] &&
        { [ "$orphan_marker" = 1 ] || { [ "$marker_owned" = 1 ] && [ "$marker_new" = 0 ]; }; }; then
        require_forwarding_guard_absent
    fi
    # opkg configures newly pulled firewall dependencies after preinst. On a
    # fresh OpenWrt install, postinst checks them before starting the service.
    if [ "$platform" = openwrt ] && ! owned && ! present "$upgrade"; then
        begin_hook_transaction
        record_preinst_stage fresh || fail 'could not record the package transaction stage'
        return 0
    fi
    runtime_tools
    begin_hook_transaction
    if ! owned; then
        record_preinst_stage fresh || fail 'could not record the package transaction stage'
        return 0
    fi
    if present "$upgrade"; then regular "$upgrade" || fail "unsafe upgrade state: $upgrade"; fi
    if service_action running; then
        hold_forwarding
        if ! publish_upgrade_state start "$held4" "$held6"; then
            if release_forwarding; then
                clear_clean_preinst_marker
            else
                guard_warning
            fi
            fail 'could not record the guarded upgrade; service left unchanged'
        fi
        if ! service_action stop; then guard_warning; fail 'could not stop the old service'; fi
    elif ! present "$upgrade"; then
        if ! publish_upgrade_state stopped 0 0; then
            clear_clean_preinst_marker
            fail 'could not record upgrade state; service left unchanged'
        fi
    fi
    if regular "$upgrade"; then
        if read -r preinst_stage_action preinst_stage_rest < "$upgrade"; then
            case "$preinst_stage_action" in
                start) record_preinst_stage running || fail 'could not record the package transaction stage' ;;
                stopped) record_preinst_stage stopped || fail 'could not record the package transaction stage' ;;
            esac
        fi
    fi
}

ipk_postinst() {
    [ "$runtime" = 1 ] || return 0
    runtime_tools
    postinst_guard_check=0
    postinst_expected_stage=
    if present "$upgrade"; then
        if regular "$upgrade" && read -r postinst_action postinst_held4 postinst_held6 postinst_extra < "$upgrade" &&
            [ "$postinst_action:$postinst_held4:$postinst_held6:$postinst_extra" = stopped:0:0: ]; then
            postinst_guard_check=1
            postinst_expected_stage=stopped
        fi
    else
        postinst_guard_check=1
        postinst_expected_stage=fresh
    fi
    if [ "$postinst_guard_check" = 1 ] && [ "$parent_transaction" = 0 ] && [ "$migration" = 0 ] &&
        { [ "$orphan_marker" = 1 ] || { [ "$marker_owned" = 1 ] && [ "$marker_new" = 0 ]; }; } &&
        ! valid_preinst_stage "$postinst_expected_stage"; then
        require_forwarding_guard_absent
    fi
    begin_hook_transaction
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
        rm -f "$upgrade" || fail 'could not clear upgrade state'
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
    if [ "$marker_owned" = 1 ] || [ "$orphan_marker" = 1 ]; then
        finish_transaction_marker || fail 'could not clear the package transaction marker'
    fi
}

ipk_prerm() {
    [ "$runtime" = 1 ] && [ "${1:-}" = remove ] || return 0
    if present "$upgrade"; then
        guard_warning
        fail 'finish the pending upgrade with opkg configure before removing the package'
    fi
    owned && regular "$controller" || fail 'will not run an unmanaged controller'
    if [ "$marker_owned" = 1 ] || [ "$orphan_marker" = 1 ]; then
        require_forwarding_guard_absent
    fi
    service_action stop || fail 'could not stop the service'
    service_action disable || fail 'could not disable the service'
    rm -f "$upgrade" || fail 'could not clear upgrade state'
    if [ "$marker_owned" = 1 ] || [ "$orphan_marker" = 1 ]; then
        finish_transaction_marker || fail 'could not clear the package transaction marker'
    fi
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
    keep_marker=0
    old_plan=
    activation_ok=0
    if [ "$result" = 0 ]; then activation_ok=1; fi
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
    if [ -n "$id" ]; then
        for path in $files; do
            rm -f "$path.$id.new"
            if [ "$recovered" = 1 ]; then rm -f "$path.$id.old"; fi
        done
    fi
    if [ -n "$transaction" ]; then rmdir "$transaction"; fi
    if [ "$recovery_active" = 1 ] && [ "$result" -ne 0 ]; then
        # Recovery works on already active files. Keep the pending state and
        # marker, and warn when a forwarding guard may still be installed.
        keep_marker=1
        if [ "$held4$held6" != 00 ]; then guard_warning; fi
    fi
    if [ "$result" = 0 ]; then
        if [ "$held4$held6" != 00 ]; then
            if ! release_forwarding; then
                guard_warning
                printf '%s\n' 'KeenProxy package: could not release the forwarding guard' >&2
                keep_marker=1
                result=1
            fi
        fi
        if [ "$result" = 0 ] && [ "$runtime" = 1 ]; then
            if ! rm -f "$upgrade"; then
                printf '%s\n' 'KeenProxy package: could not clear upgrade state' >&2
                keep_marker=1
                result=1
            fi
        fi
    elif [ "$recovery_active" = 0 ]; then
        if [ "$held4$held6" != 00 ]; then
            if [ "$recovered" = 1 ] && [ "$stopped" = 1 ] && [ -n "$old_plan" ] &&
                routing_ready "$old_plan"; then
                if ! forwarding_guard_confirmed_absent; then
                    mark_guard_setup_unresolved
                    printf '%s\n' 'KeenProxy package: could not release the forwarding guard' >&2
                    keep_marker=1
                fi
            else
                mark_guard_setup_unresolved
                keep_marker=1
            fi
        fi
        if [ "$guard_setup_unresolved" = 1 ]; then
            mark_guard_setup_unresolved
            keep_marker=1
        fi
        if [ "$recovered" = 0 ]; then
            printf '%s\n' 'KeenProxy package: service recovery did not complete; inspect the active files and backups' >&2
            keep_marker=1
        fi
        if [ "$runtime" = 1 ] && [ "$keep_marker" = 0 ] && [ "$held4$held6" = 00 ]; then
            if ! rm -f "$upgrade"; then
                printf '%s\n' 'KeenProxy package: could not clear upgrade state' >&2
                keep_marker=1
                result=1
            fi
        fi
    fi
    if [ "$keep_marker" = 0 ] && [ "$runtime" = 1 ]; then
        if [ "$marker_owned" = 1 ] &&
            { [ "$result" = 0 ] || [ "$marker_new" = 1 ] || [ "$recovery_done" = 1 ]; }; then
            if ! remove_hook_transaction; then
                printf '%s\n' 'KeenProxy package: could not clear the package transaction marker' >&2
                result=1
            fi
        elif [ "$result" = 0 ] && [ "$orphan_marker" = 1 ]; then
            if ! remove_orphan_transaction; then
                printf '%s\n' 'KeenProxy package: could not clear the package transaction marker' >&2
                result=1
            fi
        fi
    fi
    if [ "$result" -ne 0 ] && [ "$activation_ok" = 0 ] && [ -n "$transaction" ] &&
        [ "$suppress_inactive" = 0 ]; then
        inactive_notice
    fi
    exit "$result"
}

staged_matches_active() {
    for path in $files; do
        cmp -s "$stage/${path#"$prefix/"}" "$path" || return 1
    done
}

# Recover a forwarding guard kept after a failed activation once the active
# service again proves interception. A second package activation or apk fix
# can then proceed without a manual barrier deletion.
recover_apk_guard() {
    if ! regular "$upgrade"; then
        guard_warning
        fail "unsafe upgrade state: $upgrade"
    fi
    if ! read -r action saved4 saved6 extra < "$upgrade"; then
        guard_warning
        fail 'invalid upgrade state'
    fi
    # hold_forwarding always guards IPv4 and optionally IPv6.
    case "$action:$saved4:$saved6:$extra" in
        start:1:0:|start:1:1:) ;;
        *) guard_warning; fail 'invalid upgrade state' ;;
    esac
    held4=$saved4 held6=$saved6
    owned && apk_active || fail 'pending package recovery: active files do not match the release record'
    begin_hook_transaction
    runtime_tools
    if ! service_action running; then
        service_action start || fail 'pending package recovery: could not start the active service'
    fi
    plan=$(candidate_plan "$binary" allow_unknown) ||
        fail 'pending package recovery: could not validate the active configuration'
    check_candidate_nft "$binary" "$plan" ||
        fail 'pending package recovery: native nftables preflight failed'
    routing_ready "$plan" ||
        fail 'pending package recovery: active interception is not verified; recover from the LAN'
    release_forwarding || fail 'pending package recovery: could not release the forwarding guard'
    rm -f "$upgrade" || fail 'pending package recovery: could not clear upgrade state'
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
    already_active=0 suppress_inactive=0 recovery_active=0
    if [ "$prior" = 1 ] && staged_matches_active; then
        already_active=1
        suppress_inactive=1
    fi
    transaction= id= swapping=0 stopped=0 new_started=0 enable_attempted=0
    trap activation_cleanup EXIT
    trap 'exit 1' HUP INT TERM
    if [ "$runtime" = 1 ]; then
        if present "$upgrade"; then
            recovery_active=1
            suppress_inactive=1
            recover_apk_guard
            recovery_done=1
            recovery_active=0
            if staged_matches_active; then return 0; fi
            suppress_inactive=0
        fi
        # A stopped-service retry skips hold_forwarding; do not consume an
        # adopted hook/orphan marker while an earlier guard is still active.
        if [ "$parent_transaction" = 0 ] && [ "$migration" = 0 ] &&
            { [ "$orphan_marker" = 1 ] || { [ "$marker_owned" = 1 ] && [ "$marker_new" = 0 ]; }; }; then
            require_forwarding_guard_absent
        fi
        runtime_tools
        # Reserve the package transaction before creating configuration.
        begin_hook_transaction
        retained_config=0
        if present "$config"; then retained_config=1; fi
        ensure_config || fail 'could not create the starter configuration'
        if [ "$prior" = 1 ] && service_action running; then
            start=1
            new_plan=$(candidate_plan "$candidate") ||
                fail 'could not verify the staged firewall plan before stopping the service'
        elif [ "$prior" = 0 ] && [ "$retained_config" = 1 ]; then
            new_plan=$(candidate_plan "$candidate" allow_unknown) ||
                fail 'could not verify the staged firewall plan'
        fi
        check_candidate_nft "$candidate" "$new_plan" || fail 'native nftables preflight failed'
    fi
    ensure_share_dir
    transaction=$(mktemp -d "$share/.activate.XXXXXXXX") || fail 'could not stage the activation'
    id=${transaction##*/}
    for path in $files; do
        cp -p "$stage/${path#"$prefix/"}" "$path.$id.new" ||
            fail 'could not stage package files'
        if present "$path"; then
            ln "$path" "$path.$id.old" || fail 'could not preserve package files'
        fi
    done
    if [ "$runtime" = 1 ] && [ "$prior" = 1 ] && [ "$start" = 1 ]; then
        hold_forwarding
        if ! publish_upgrade_state start "$held4" "$held6"; then
            release_forwarding || guard_warning
            fail 'could not record the guarded upgrade; service left unchanged'
        fi
        stopped=1
        service_action stop || fail 'could not stop the old service'
        # A concurrent Apply may have saved a different plan before shutdown.
        new_plan=$(candidate_plan "$candidate") ||
            fail 'could not verify the staged firewall plan after stopping the service'
        check_candidate_nft "$candidate" "$new_plan" ||
            fail 'native nftables preflight failed after stopping the service'
    fi
    swapping=1
    for path in $files; do
        mv -f "$path.$id.new" "$path" || fail 'could not activate package files'
    done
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

# 0: a release guard rule is present; 1: confirmed absent; 2: cannot check.
# A successful -S listing must also be confirmed by the same missing-rule
# diagnostic accepted by remove_guard; unexpected reporting is indeterminate.
guard_family_state() {
    guard_probe_tool=$1
    [ -x "$firewall/$guard_probe_tool" ] || return 2
    if ! guard_probe_rules=$(LC_ALL=C "$firewall/$guard_probe_tool" -w -t filter -S FORWARD 2>/dev/null); then
        return 2
    fi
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
    guard_probe_error=$(LC_ALL=C guard_rule "$guard_probe_tool" -C 2>&1) || guard_probe_status=$?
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

guard_family_confirmed_absent() {
    guard_absent_state=0
    guard_family_state "$1" || guard_absent_state=$?
    [ "$guard_absent_state" = 1 ]
}

# Both families are required so a retained marker cannot hide an IPv6 guard
# when ip6tables is missing.
forwarding_guard_present() {
    for guard_family in iptables ip6tables; do
        guard_probe_state=0
        guard_family_state "$guard_family" || guard_probe_state=$?
        case "$guard_probe_state" in
            0) return 0 ;;
            1) ;;
            *) return 2 ;;
        esac
    done
    return 1
}

require_forwarding_guard_absent() {
    require_guard_status=0
    forwarding_guard_present || require_guard_status=$?
    if [ "$require_guard_status" = 0 ]; then
        guard_warning
        fail 'a forwarding guard remains active; recover the service from the LAN before removing the package'
    fi
    if [ "$require_guard_status" = 2 ]; then
        fail 'cannot verify that the forwarding guard is absent; repair the firewall tools before removing the package'
    fi
    return 0
}

# Release guarded families; when remove_guard reports an error, an independent
# two-family probe may still positively confirm both guards are gone (for
# example a -D that removed the IPv6 rule but returned an error). Keep
# remove_guard's own semantics and original diagnostics; only clear held flags
# for cleanup decisions after confirmed absence.
forwarding_guard_confirmed_absent() {
    release_forwarding && return 0
    release_probe_status=0
    forwarding_guard_present || release_probe_status=$?
    if [ "$release_probe_status" = 1 ]; then
        held4=0 held6=0
        return 0
    fi
    return 1
}

# A failed guard setup is provably clean only after confirming both families
# have no guard rule. Otherwise retain pending state and warn. Only an IPK
# preinst-created marker is removed here; APK activation cleanup runs in its
# EXIT trap after this has recorded unresolved guard state.
handle_guard_setup_failure() {
    if [ "$held4$held6" != 00 ]; then
        mark_guard_setup_unresolved
        return 0
    fi
    if present "$upgrade"; then return 0; fi
    guard_setup_probe=0
    forwarding_guard_present || guard_setup_probe=$?
    if [ "$guard_setup_probe" != 1 ]; then
        mark_guard_setup_unresolved
        return 0
    fi
    # Both families are proved absent; release the unresolved marker guard.
    guard_setup_unresolved=0
    [ "$hook" = ipk-preinst ] || return 0
    [ "$marker_new" = 1 ] || return 0
    if ! finish_transaction_marker; then
        printf '%s\n' 'KeenProxy package: could not clear the package transaction marker' >&2
    fi
}

apk_remove() {
    # A rejected first activation over unrelated files leaves no owner and no
    # transaction state. Let the package manager forget that staged package
    # without touching foreign files, as before transaction markers existed.
    if ! owned; then
        if [ "$migration" = 1 ] && [ "$marker_owned" = 0 ] &&
            [ "$orphan_marker" = 0 ] && [ "$parent_transaction" = 0 ]; then
            # A valid live migration owns the marker and forwarding guard.
            # Allow installer rollback removal only with no live files or
            # pending upgrade state; the installer keeps the guard and marker.
            for path in $files; do
                if present "$path"; then
                    fail 'refusing to remove unmanaged or partial KeenProxy files during migration; recover the package state before removing'
                fi
            done
            if present "$upgrade"; then
                guard_warning
                fail "pending package update and forwarding guard recovery during migration; resolve the guard and run apk fix $package before removing"
            fi
            return 0
        fi
        if [ "$marker_owned" = 0 ] && [ "$orphan_marker" = 0 ] &&
            [ "$parent_transaction" = 0 ] && [ "$migration" = 0 ] &&
            ! present "$upgrade"; then
            return 0
        fi
        for path in $files; do
            if present "$path"; then
                fail 'refusing to remove unmanaged or partial KeenProxy files; inspect and recover the package state before removing'
            fi
        done
        if present "$upgrade"; then
            guard_warning
            fail "pending package update and forwarding guard recovery; resolve the guard and run apk fix $package before removing"
        fi
        require_forwarding_guard_absent
        if [ "$parent_transaction" = 0 ] && [ "$migration" = 0 ]; then
            finish_transaction_marker || fail 'could not clear the package transaction marker'
        fi
        return 0
    fi
    apk_active || fail 'refusing to remove modified live files'
    if [ "$runtime" = 1 ] && present "$upgrade"; then
        guard_warning
        fail "finish the pending package update and guard recovery with apk fix $package before removing"
    fi
    if [ "$marker_owned" = 1 ] || [ "$orphan_marker" = 1 ]; then
        require_forwarding_guard_absent
    fi
    if [ "$runtime" = 1 ]; then
        service_action stop || fail 'could not stop the service; leaving active files intact'
        service_action disable || fail 'could not disable the service; leaving active files intact'
    fi
    rm -f "$binary" "$controller" "$record" "$owner" ||
        fail 'could not remove the package files'
    if [ "$marker_owned" = 1 ] || [ "$orphan_marker" = 1 ]; then
        finish_transaction_marker || fail 'could not clear the package transaction marker'
    fi
}

case "$hook" in
    ipk-preinst) ipk_preinst ;;
    ipk-postinst) ipk_postinst ;;
    ipk-prerm) ipk_prerm "$@" ;;
    apk-activate) apk_activate ;;
    apk-remove) apk_remove ;;
esac
