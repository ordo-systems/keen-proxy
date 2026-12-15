#!/bin/sh
set -eu

[ -f /.dockerenv ] && [ -f /work/keenproxy ] && [ -n "${KP_OPENWRT_VERSION:-}" ] ||
    { echo 'Run this scenario with make integration-openwrt' >&2; exit 1; }
# The rootfs tarball is pinned by URL and checksum; verify its identity too.
grep -Fxq -e "DISTRIB_RELEASE='$KP_OPENWRT_VERSION'" -e "DISTRIB_RELEASE=\"$KP_OPENWRT_VERSION\"" \
    /etc/openwrt_release

mkdir -p /var/lock /var/run
opkg update
opkg install iptables-nft iptables-mod-tproxy curl ip-full
iptables --version | grep -F '(nf_tables)'
# The pinned userspaces ship nftables-json; fail early if inventory is not JSON.
inventory=$(nft -j -a list tables)
test -n "$(printf '%s' "$inventory" | jsonfilter -e '@.nftables[0].metainfo.version')"

umask 077
cleanup() {
    rc=$?
    trap - EXIT
    if [ "$rc" -ne 0 ]; then
        for log in /tmp/smoke-wan.log /tmp/smoke-traffic.log /tmp/daemon.log; do
            if [ -f "$log" ]; then cat "$log" >&2 || :; fi
        done
        nft list ruleset >&2 || :
    fi
    for child in ${traffic_pid:-} ${pid:-} ${echo_pid:-} ${ubus_pid:-}; do
        kill "$child" 2>/dev/null || :
        wait "$child" || :
    done
    exit "$rc"
}
trap cleanup EXIT

# The routed peer observes a different source address only if KeenProxy
# intercepts this ordinary UDP port and selects its source-bound outbound.
echo 1 >/proc/sys/net/ipv4/ip_forward
for side in lan wan; do
    ip netns add "smoke-$side"
    ip link add "kp-smoke-$side" type veth peer name eth0 netns "smoke-$side"
    ip link set "kp-smoke-$side" up
    ip -n "smoke-$side" link set eth0 up
done
ip addr add 192.0.2.1/24 dev kp-smoke-lan
ip addr add 198.51.100.1/24 dev kp-smoke-wan
ip addr add 198.51.100.10/32 dev kp-smoke-wan
ip -n smoke-lan addr add 192.0.2.2/24 dev eth0
ip -n smoke-wan addr add 198.51.100.2/24 dev eth0
ip -n smoke-lan route add default via 192.0.2.1
ip -n smoke-wan route add default via 198.51.100.1
ip netns exec smoke-wan /work/udp-probe serve 198.51.100.2:3978 >/tmp/smoke-wan.log 2>&1 &
echo_pid=$!
for i in $(seq 1 5); do
    if grep -qx ready /tmp/smoke-wan.log; then break; fi
    kill -0 "$echo_pid"
    sleep 1
done
grep -qx ready /tmp/smoke-wan.log
probe_udp() { ip netns exec smoke-lan /work/udp-probe probe 198.51.100.2:3978 "$1"; }

# Use real firewall4 and UCI with static devices: this container does not boot
# OpenWrt or run netifd. Do not start fw4 until testing its absence on Apply.
mkdir -p /var/run/ubus
ubusd &
ubus_pid=$!
for i in $(seq 1 5); do
    if [ -S /var/run/ubus/ubus.sock ]; then break; fi
    kill -0 "$ubus_pid"
    sleep 1
done
test -S /var/run/ubus/ubus.sock
cp /etc/config/firewall /tmp/smoke-original-firewall
cat >/etc/config/firewall <<'UCI'
config defaults
    option input DROP
    option output ACCEPT
    option forward DROP
config zone
    option name lan
    list device kp-smoke-lan
    option input ACCEPT
    option output ACCEPT
    option forward ACCEPT
config zone
    option name wan
    list device kp-smoke-wan
    option input DROP
    option output ACCEPT
    option forward DROP
config forwarding
    option src lan
    option dest wan
UCI

mkdir -m 700 /tmp/keenproxy-config
config=/tmp/keenproxy-config/config.yaml
cat >"$config" <<'YAML'
lan: {interface: kp-smoke-lan, wan: kp-smoke-wan}
api: {listen: '127.0.0.1:8086', token_file: /tmp/token}
dns: {listen: '192.0.2.1:5354', upstreams: ['udp://198.51.100.2:53']}
intercept: {mode: tproxy}
firewall: {backend: iptables}
networks:
  - {name: LAN, cidr: 192.0.2.0/24, mode: split}
connections:
  - id: alternate-source
    type: singbox
    outbound: {type: direct, inet4_bind_address: 198.51.100.10}
groups:
  - {name: Ordinary UDP, target: alternate-source, udp_ports: ['3978']}
YAML
# A trusted setting left by a different firmware must not park OpenWrt at startup.
marker=$config.autoload-tproxy
: >"$marker"
cat /proc/sys/kernel/random/uuid >/tmp/token
IFS= read -r token </tmp/token
KEENPROXY_FW4_EVENTS=1 /work/keenproxy -config "$config" -rule-sets /tmp/rules -watch 10m \
    -iptables "$(command -v iptables)" -iptables-restore "$(command -v iptables-restore)" >/tmp/daemon.log 2>&1 &
pid=$!

api() { curl -fsS --max-time 5 -H "Authorization: Bearer $token" "$@"; }
base=http://127.0.0.1:8086/api
for i in $(seq 1 30); do
    if api "$base/config" >/tmp/tproxy.json 2>/dev/null; then break; fi
    kill -0 "$pid"
    sleep 1
done
test -s /tmp/tproxy.json
assert_active() {
    status=$(api "$base/status")
    printf '%s\n' "$status" | grep -Eq '"mode"[[:space:]]*:[[:space:]]*"'"$1"'"'
    printf '%s\n' "$status" | grep -Eq '"firewall"[[:space:]]*:[[:space:]]*true'
}
assert_tproxy_rule() {
    rules=$(iptables -w -t mangle -S PREROUTING)
    test "$(printf '%s\n' "$rules" | grep -cFx -- '-A PREROUTING -j KEENPROXY_UDP')" = 1
    rules=$(iptables -w -t mangle -S KEENPROXY_UDP)
    printf '%s\n' "$rules" | grep -F -- ' -i kp-smoke-lan ' | grep -qF -- ' -j TPROXY '
    rules=$(iptables-save)
    if printf '%s\n' "$rules" | grep -E '^-A KEENPROXY_.* -j (REDIRECT|TPROXY|REJECT)( |$)' |
        grep -vF -- ' -i kp-smoke-lan '; then
        echo 'iptables interception must be scoped to the LAN, not either WAN' >&2
        exit 1
    fi
}
apply() { api -X PUT -H 'Content-Type: application/json' --data-binary "@$1" "$base/config" >/dev/null; }
assert_manual_wans() {
    test "$(jsonfilter -i "$1" -e '@.lan.wan')" = kp-smoke-wan
    test "$(jsonfilter -i "$1" -e '@.lan.additional_wans[*]')" = kp-smoke-stby
}

# The legacy IPv4 inventory is not authoritative for this backend.
test "$(jsonfilter -i /tmp/tproxy.json -e '@.lan.wan')" = kp-smoke-wan
readiness=$(api "$base/diagnostics/tproxy")
printf 'TPROXY readiness: %s\n' "$readiness"
assert_active tproxy
test -f "$marker"
api -X PUT -H 'Content-Type: application/json' -d '{"enabled":false}' \
    "$base/diagnostics/kernel-modules/tproxy/autoload" >/dev/null
test ! -e "$marker"
echo 'PASS: stale Keenetic opt-in does not block OpenWrt TPROXY startup'
printf '%s\n' "$readiness" | grep -Eq '"state"[[:space:]]*:[[:space:]]*"unknown"'
modules=$(api "$base/diagnostics/kernel-modules")
case "$modules" in *'"autoload"'*|*'"can_autoload"'*) exit 1 ;; esac
code=$(curl -sS --max-time 5 -o /dev/null -w '%{http_code}' -X PUT \
    -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
    -d '{"enabled":true}' "$base/diagnostics/kernel-modules/tproxy/autoload")
test "$code" = 409
test ! -e "$marker"
echo 'PASS: OpenWrt nftables rejects Keenetic firmware autoload enrollment'
assert_active tproxy
assert_tproxy_rule

# REDIRECT cannot use an active UDP-port group. Keep its selector for TPROXY.
sed -e 's/"mode"[[:space:]]*:[[:space:]]*"tproxy"/"mode":"redirect"/' \
    -e 's/"name"[[:space:]]*:[[:space:]]*"Ordinary UDP"/"disabled":true,&/' \
    /tmp/tproxy.json >/tmp/redirect.json
test "$(jsonfilter -i /tmp/redirect.json -e '@.groups[0].disabled')" = true
apply /tmp/redirect.json
assert_active redirect
rules=$(iptables -w -t mangle -S PREROUTING)
if printf '%s\n' "$rules" | grep -qFx -- '-A PREROUTING -j KEENPROXY_UDP'; then
    echo 'REDIRECT left the TPROXY entry jump enabled' >&2
    exit 1
fi
# Restoring TPROXY is a new edit, not a replay of the startup revision.
api "$base/config" >/tmp/current.json
sed -e 's/"mode"[[:space:]]*:[[:space:]]*"redirect"/"mode":"tproxy"/' \
    -e 's/"disabled"[[:space:]]*:[[:space:]]*true[[:space:]]*,[[:space:]]*\("name"[[:space:]]*:[[:space:]]*"Ordinary UDP"\)/"disabled":false,\1/' \
    /tmp/current.json >/tmp/restore-tproxy.json
test "$(jsonfilter -i /tmp/restore-tproxy.json -e '@.groups[0].disabled')" = false
apply /tmp/restore-tproxy.json
assert_active tproxy
assert_tproxy_rule
echo 'OpenWrt: saved TPROXY and TPROXY → REDIRECT → TPROXY passed'

# Use the existing veth facility to model a numbered standby with no default
# route; a manual exclusion must not need netifd or Keenetic discovery.
test ! -S /var/run/ndm.core.socket
ip link add kp-smoke-stby type veth peer name kp-smoke-peer
ip addr add 203.0.113.1/24 dev kp-smoke-stby
ip link set kp-smoke-peer up
ip link set kp-smoke-stby up
api "$base/config" >/tmp/current.json
sed 's/"wan"[[:space:]]*:[[:space:]]*"kp-smoke-wan"/&,"additional_wans":["kp-smoke-stby"]/' \
    /tmp/current.json >/tmp/standby.json
apply /tmp/standby.json
api "$base/config" >/tmp/current.json
assert_manual_wans /tmp/current.json
assert_tproxy_rule
probe_udp 198.51.100.10
echo 'PASS: authenticated Apply adds a manual standby without intercepting either WAN in iptables'

assert_no_nft_table() {
    tables=$(nft list tables)
    if printf '%s\n' "$tables" | grep -qxF "table $1 $2"; then
        echo "Unexpected nft table: $1 $2" >&2
        exit 1
    fi
}
assert_firewall_status() {
    status=$(api "$base/firewall/status")
    printf 'Firewall status: %s\n' "$status"
    test "$(printf '%s' "$status" | jsonfilter -e '@.backend')" = "$1"
    test "$(printf '%s' "$status" | jsonfilter -e '@.state')" = active
    test "$(printf '%s' "$status" | jsonfilter -e '@.tproxy_route')" = true
}
assert_fw4_dstnat() {
    nft -n -y list chain inet fw4 dstnat | grep -F 'type nat hook prerouting priority -100;'
}
assert_native_hook() {
    hook=$(nft -n -y list chain ip keenproxy "$1")
    printf '%s\n' "$hook" | grep -F "$2"
    printf '%s\n' "$hook" | grep -E "$3"
}
assert_native_interception() {
    assert_firewall_status nftables
    test "$(printf '%s' "$status" | jsonfilter -e '@.table_present')" = true
    for chain in dns tcp_redirect udp_tproxy quic_guard; do
        test "$(printf '%s' "$status" | jsonfilter -e "@.hooks.$chain")" = true
    done
    assert_native_hook dns 'type nat hook prerouting priority -99;' 'redirect to :5354'
    assert_native_hook tcp_redirect 'type nat hook prerouting priority -98;' 'redirect to :7901-7932([[:space:]]|$)'
    assert_native_hook udp_tproxy 'type filter hook prerouting priority -97;' 'tproxy to 127\.0\.0\.1:7902'
    assert_native_hook quic_guard 'type filter hook forward priority -5;' 'reject'
    hooks=$(nft list table ip keenproxy)
    test "$(printf '%s\n' "$hooks" | grep -cE '^[[:space:]]*type [^[:space:]]+ hook ')" = 4
    if printf '%s\n' "$hooks" | grep -E '[[:space:]](redirect to|tproxy to|reject)([[:space:]]|$)' |
        grep -vF 'iifname "kp-smoke-lan"'; then
        echo 'Native nftables interception must be scoped to the LAN, not either WAN' >&2
        exit 1
    fi
    # Detached iptables chains may remain, but no jump can reach them.
    rules=$(iptables-save)
    if printf '%s\n' "$rules" | grep -Eq ' -(j|g) KEENPROXY_'; then
        echo 'Native nftables left legacy interception jumps enabled' >&2
        exit 1
    fi
    probe_udp 198.51.100.10
}

api "$base/config" >/tmp/current.json
sed 's/"backend"[[:space:]]*:[[:space:]]*"iptables"/"backend":"nftables"/' /tmp/current.json >/tmp/native.json
assert_no_nft_table inet fw4
code=$(curl -sS --max-time 5 -o /tmp/missing-fw4.json -w '%{http_code}' -X PUT \
    -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
    --data-binary @/tmp/native.json "$base/config")
if [ "$code" != 422 ]; then
    printf 'Expected nftables Apply without fw4 to fail, got HTTP %s\n' "$code" >&2
    cat /tmp/missing-fw4.json >&2
    exit 1
fi
assert_firewall_status iptables
assert_no_nft_table ip keenproxy
assert_tproxy_rule
probe_udp 198.51.100.10
echo 'PASS: missing fw4 rejects native Apply without displacing iptables'

# Fault injection removes a jump, not the firewall4 program. A real fw4
# startup emits the event; the periodic watchdog is set to ten minutes.
iptables -w -t mangle -D PREROUTING -j KEENPROXY_UDP
fw4 start
assert_fw4_dstnat
for i in $(seq 1 10); do
    if iptables -w -t mangle -C PREROUTING -j KEENPROXY_UDP 2>/dev/null; then break; fi
    kill -0 "$pid"
    sleep 1
done
assert_tproxy_rule
probe_udp 198.51.100.10
echo 'PASS: fw4 start restores the legacy jump without a watchdog tick'

apply /tmp/native.json
assert_native_interception
echo 'PASS: authenticated Apply activates only the native nftables hooks'

# Delete only KeenProxy's table to model damage. The unproxied probe proves
# neither backend is intercepting until the actual firewall4 reload.
audit=$(api "$base/journal/audit?target=firewall&limit=1")
previous_event=$(printf '%s' "$audit" | jsonfilter -e '@.entries[0].id')
nft delete table ip keenproxy
assert_no_nft_table ip keenproxy
probe_udp 192.0.2.2
fw4 reload
assert_fw4_dstnat
for i in $(seq 1 10); do
    if nft list chain ip keenproxy udp_tproxy >/dev/null 2>&1; then break; fi
    kill -0 "$pid"
    sleep 1
done
assert_native_interception
api "$base/config" >/tmp/current.json
assert_manual_wans /tmp/current.json
audit=$(api "$base/journal/audit?target=firewall&limit=1")
event=$(printf '%s' "$audit" | jsonfilter -e '@.entries[0].id')
test -n "$event"
test "$event" != "$previous_event"
test "$(printf '%s' "$audit" | jsonfilter -e '@.entries[0].firewall.trigger')" = fw4_event
test "$(printf '%s' "$audit" | jsonfilter -e '@.entries[0].firewall.outcome')" = restored
echo 'PASS: fw4 reload restores native interception without a watchdog tick'

# Keep generating LAN traffic during real firewall4 changes, allowing transient
# probe failures. Check working interception after each change.
(
    probe_udp 198.51.100.10
    : >/tmp/smoke-traffic.ready
    while [ ! -f /tmp/smoke-traffic.stop ]; do
        probe_udp 198.51.100.10 || :
        # Use whole seconds for BusyBox builds without fractional sleep.
        sleep 1
    done
) >/tmp/smoke-traffic.log 2>&1 &
traffic_pid=$!
for i in $(seq 1 5); do
    if [ -f /tmp/smoke-traffic.ready ]; then break; fi
    kill -0 "$traffic_pid"
    sleep 1
done
test -f /tmp/smoke-traffic.ready
for action in restart reload restart reload; do
    kill -0 "$traffic_pid"
    status=$(api "$base/firewall/status")
    previous_reconcile=$(printf '%s' "$status" | jsonfilter -e '@.last_reconcile' || :)
    fw4 "$action"
    # A timestamp change is a settling hint, not attribution to this command.
    for i in $(seq 1 10); do
        status=$(api "$base/firewall/status")
        reconcile=$(printf '%s' "$status" | jsonfilter -e '@.last_reconcile' || :)
        if [ -n "$reconcile" ] && [ "$reconcile" != "$previous_reconcile" ] &&
            [ "$(printf '%s' "$status" | jsonfilter -e '@.state')" = active ]; then
            break
        fi
        kill -0 "$pid"
        sleep 1
    done
    printf 'Firewall reconcile timestamp around fw4 %s: %s -> %s\n' \
        "$action" "${previous_reconcile:-unknown}" "${reconcile:-unknown}"
    assert_fw4_dstnat
    assert_native_interception
    kill -0 "$traffic_pid"
    printf 'PASS: fw4 %s leaves unique native hooks and working LAN interception\n' "$action"
done
: >/tmp/smoke-traffic.stop
wait "$traffic_pid"
traffic_pid=

# Rollback is a normal Apply of the previous saved configuration, not a
# daemon restart or a direct edit of either firewall.
api "$base/config/previous" >/tmp/previous.json
test "$(jsonfilter -i /tmp/previous.json -e '@.firewall.backend')" = iptables
assert_manual_wans /tmp/previous.json
apply /tmp/previous.json
assert_firewall_status iptables
assert_no_nft_table ip keenproxy
assert_tproxy_rule
probe_udp 198.51.100.10
echo 'PASS: applying the previous config rolls back to iptables only'

# Remove only the test standby from the latest draft. The WAN edit permanently
# enabled strict ingress; every other LAN field must return to the startup value.
api "$base/config" >/tmp/current.json
sed 's/,[[:space:]]*"additional_wans"[[:space:]]*:[[:space:]]*\[[^]]*\]//' \
    /tmp/current.json >/tmp/restore-lan.json
apply /tmp/restore-lan.json
api "$base/config" >/tmp/current.json
if [ "$(jsonfilter -i /tmp/current.json -e '@.lan.strict_ingress')" != true ]; then
    echo 'FAIL: standby removal did not retain strict ingress' >&2
    exit 1
fi
lan_without_strict_ingress() {
    jsonfilter -i "$1" -e '@.lan' |
        sed 's/,[[:space:]]*"strict_ingress"[[:space:]]*:[[:space:]]*true\([[:space:]]*}\)$/\1/'
}
original_lan=$(lan_without_strict_ingress /tmp/tproxy.json)
restored_lan=$(lan_without_strict_ingress /tmp/current.json)
if [ -z "$original_lan" ] || [ "$restored_lan" != "$original_lan" ]; then
    echo 'FAIL: restored LAN fields differ from startup independently of strict ingress' >&2
    exit 1
fi
ip link del kp-smoke-stby
assert_tproxy_rule
probe_udp 198.51.100.10

kill "$pid"
wait "$pid"
pid=
if grep -F 'firewall4 event watcher stopped' /tmp/daemon.log; then
    echo 'FAIL: clean shutdown reported a firewall4 watcher failure' >&2
    exit 1
fi
fw4 stop
mv /tmp/smoke-original-firewall /etc/config/firewall
kill "$echo_pid" "$ubus_pid"
wait "$echo_pid" || :
wait "$ubus_pid" || :
echo_pid= ubus_pid=
ip netns del smoke-lan
ip netns del smoke-wan
sh /work/update-guard.sh
