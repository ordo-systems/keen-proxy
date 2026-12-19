#!/bin/sh
# Drive the native bootstrap and procd on a real nftables forwarding path.
set -eu

config=/etc/keenproxy/config.yaml
lock=/var/lock/keenproxy-install.lock
raw_marker=/usr/share/keenproxy/raw-only
assert_raw_optout() {
    [ -f "$raw_marker" ] && [ ! -L "$raw_marker" ] &&
        printf '1\n' | cmp -s - "$raw_marker"
}
assert_no_raw_optout() {
    [ ! -e "$raw_marker" ] && [ ! -L "$raw_marker" ]
}
unchanged_legacy() {
    cmp /tmp/legacy-current.yaml "$config"
    cmp /tmp/legacy-previous.yaml "$config.previous"
    test ! -e "$config.store"
}

# Called by rc.common only after the real procd instance reported startup.
if [ "${1:-}" = legacy-ready ]; then
    test -d "$lock"
    grep -Eq '^active [0-9]+$' /var/run/keenproxy/startup-state
    unchanged_legacy
    if [ "$2" = fail ]; then
        # Fail the old installer's routing check, not candidate validation or procd startup.
        iptables -w -t nat -D PREROUTING -j KEENPROXY_TCP
    fi
    exit 0
fi

opkg install ip-full ip6tables-nft dnsmasq
ip6tables --version | grep -F '(nf_tables)'
mkdir -p /var/run/ubus
ubusd &
for attempt in $(seq 1 10); do
    [ -S /var/run/ubus/ubus.sock ] && break
    sleep 1
done
/sbin/procd -S &
for attempt in $(seq 1 10); do
    ubus -t 1 list service 2>/dev/null | grep -qx service && break
    sleep 1
done
ubus -t 1 list service | grep -qx service

echo 1 >/proc/sys/net/ipv4/ip_forward
for side in lan wan; do
    ip netns add "$side"
    ip link add "kp-$side" type veth peer name eth0 netns "$side"
    ip link set "kp-$side" up
    ip -n "$side" link set eth0 up
done
ip addr add 192.0.2.1/24 dev kp-lan
ip addr add 198.51.100.1/24 dev kp-wan
ip addr add 2001:db8:1::1/64 dev kp-lan nodad
ip addr add 2001:db8:2::1/64 dev kp-wan nodad
ip -n lan addr add 192.0.2.2/24 dev eth0
ip -n wan addr add 198.51.100.2/24 dev eth0
ip -n lan addr add 2001:db8:1::2/64 dev eth0 nodad
ip -n wan addr add 2001:db8:2::2/64 dev eth0 nodad
ip -n lan route add default via 192.0.2.1
ip -n wan route add default via 198.51.100.1
ip -n lan -6 route add default via 2001:db8:1::1
ip -n wan -6 route add default via 2001:db8:2::1
echo 1 >/proc/sys/net/ipv6/conf/all/forwarding

/work/keenproxy-detour-test -test.list '^TestPlatformNativeDetourTraffic$' | grep -qx TestPlatformNativeDetourTraffic
KP_PLATFORM_IPTABLES="$(command -v iptables)" KP_PLATFORM_IPTABLES_RESTORE="$(command -v iptables-restore)" \
    /work/keenproxy-detour-test -test.run '^TestPlatformNativeDetourTraffic$' -test.v

# The shared ECH scenario binds its own DNS and TLS origin to the idle
# 198.51.100.2:53 and 198.51.100.2:18085; nothing else in this topology claims
# them, and the LAN client's 192.0.2.1:53 stays free for the DNS REDIRECT.
/work/keenproxy-detour-test -test.list '^TestPlatformNativeECHRouting$' | grep -qx TestPlatformNativeECHRouting
output=$(KP_PLATFORM_IPTABLES="$(command -v iptables)" KP_PLATFORM_IPTABLES_RESTORE="$(command -v iptables-restore)" \
    /work/keenproxy-detour-test -test.run '^TestPlatformNativeECHRouting$' -test.v 2>&1) || {
    printf '%s\n' "$output"
    exit 1
}
printf '%s\n' "$output"
printf '%s\n' "$output" | grep -q '^--- PASS: TestPlatformNativeECHRouting'

sh /work/udp-ports.sh OpenWrt "$(command -v iptables)" "$(command -v iptables-restore)"

mkdir -p /etc/keenproxy
cat >"$config" <<'YAML'
# Keep the exact legacy bytes for a manual downgrade.
schema_version: 1
lan: {interface: kp-lan}
api: {listen: '127.0.0.1:8086', token_file: /etc/keenproxy/token}
# LAN DNS REDIRECT targets the ingress address rather than loopback.
dns: {listen: '192.0.2.1:5354', upstreams: ['udp://198.51.100.2:53']}
intercept: {mode: redirect}
groups:
  - {name: Current mixed, target: block, entries: [match.test, 203.0.113.42], disabled_entries: [match.test]}
  - {name: Current direct, target: direct, entries: [direct.test]}
YAML
sed 's/Current mixed/Previous mixed/; s/203\.0\.113\.42/203.0.113.43/' "$config" >"$config.previous"
cp "$config" /tmp/legacy-current.yaml
cp "$config.previous" /tmp/legacy-previous.yaml
cat >/usr/bin/probe-forwarding <<'SH'
#!/bin/sh
set -eu
probe() {
    host=$1
    shift
    case "$host" in
        *:*) ip netns exec lan ping6 "$@" "$host" ;;
        *) ip netns exec lan ping "$@" "$host" ;;
    esac
}
case "$1" in
    open) probe 198.51.100.2 -c 2 -W 2; probe 2001:db8:2::2 -c 2 -W 2 ;;
    blocked)
        if probe 198.51.100.2 -c 1 -W 1 >/dev/null || probe 2001:db8:2::2 -c 1 -W 1 >/dev/null; then
            touch /tmp/forwarding-leak
            exit 1
        fi
        probe 192.0.2.1 -c 1 -W 1
        probe 2001:db8:1::1 -c 1 -W 1
        ;;
esac
SH
chmod 755 /usr/bin/probe-forwarding

# The container has no external release dependency. Only the download boundary
# is substituted after installing the real userspace packages.
curl_path=$(command -v curl)
mv "$curl_path" "$curl_path.original"
cat >"$curl_path" <<'SH'
#!/bin/sh
set -eu
while [ "$#" -gt 0 ]; do
    case "$1" in
        https://*/releases/download/*) src=${1#*/releases/download/} ;;
        -o) shift; out=$1 ;;
    esac
    shift
done
cp "/tmp/mirror/$src" "$out"
SH
chmod 755 "$curl_path"

snapshot_config() {
    token=$(cat /etc/keenproxy/token)
    for endpoint in config config/previous; do
        "$curl_path.original" -fsS --retry 4 --retry-delay 1 --retry-connrefused --max-time 5 \
            -H "Authorization: Bearer $token" "http://127.0.0.1:8086/api/$endpoint" \
            -o "/tmp/$1-${endpoint##*/}.json"
        # The API's draft revision token intentionally changes after a restart.
        jsonfilter -i "/tmp/$1-${endpoint##*/}.json" \
            -e '@.groups' -e '@.lan' -e '@.dns' -e '@.intercept' \
            >"/tmp/$1-${endpoint##*/}.routing"
        test -s "/tmp/$1-${endpoint##*/}.routing"
    done
}

for tag in v1.2.3 v1.2.4 v1.2.5; do
    dir="/tmp/mirror/$tag"
    mkdir -p "$dir"
    cp /work/keenproxy "$dir/keenproxy-linux-arm64"
    {
        printf '%s\n' '#!/bin/sh /etc/rc.common' \
            'if [ "${action:-}" = start ] && [ -f /tmp/check-forwarding ]; then probe-forwarding blocked || exit 1; fi'
        sed -e '1d' -e 's/^start_service()/stock_start_service()/' \
            -e 's/^service_started()/stock_service_started()/' /work/tools/keenproxy.openwrt
        cat <<'SH'
start_service() {
    if [ -n "${KP_REQUIRE_RAW_MARKER:-}" ]; then
        [ -f /usr/share/keenproxy/raw-only ] && [ ! -L /usr/share/keenproxy/raw-only ] &&
            printf '1\n' | cmp -s - /usr/share/keenproxy/raw-only || {
                echo 'FAIL: explicit --raw did not persist its opt-out before service start' >&2
                return 1
            }
    fi
    stock_start_service
}
service_started() {
    stock_service_started || return 1
    [ -z "${KP_LEGACY_UPGRADE:-}" ] ||
        sh /work/update-guard.sh legacy-ready "$KP_LEGACY_UPGRADE"
}
SH
    } >"$dir/keenproxy.openwrt"
    if [ "$tag" = v1.2.4 ]; then
        printf '%s\n' '#!/bin/sh' '[ "$1" = -dry-run ]' >"$dir/keenproxy-linux-arm64"
    fi
    (cd "$dir" && sha256sum keenproxy-linux-arm64 keenproxy.openwrt >SHA256SUMS)
done

legacy=/tmp/mirror/v0.14.4
legacy111=/tmp/mirror/v1.1.1
# Baseline installed by the released v0.14.4 bootstrap: an old raw
# installation with no raw-only opt-out marker.
legacy_install() {
    KEENPROXY_PLATFORM=openwrt sh -s -- --version v0.14.4 <"$legacy/bootstrap.sh"
}
# The updated bootstrap's raw paths are explicit so a package default cannot
# select package installation for the synthetic raw releases.
install() { KEENPROXY_PLATFORM=openwrt sh /work/tools/bootstrap.sh --raw --version "$1"; }
install_marked() {
    KP_REQUIRE_RAW_MARKER=1 KEENPROXY_PLATFORM=openwrt \
        sh /work/tools/bootstrap.sh --raw --version "$1"
}
legacy_upgrade() {
    KP_LEGACY_UPGRADE="$1" KEENPROXY_PLATFORM=openwrt sh -s -- \
        --version v1.2.3 --expect-current v0.14.4 --expect-variant full <"$legacy/bootstrap.sh"
}
if ! probe-forwarding open; then
    ip -n lan -6 route get 2001:db8:2::2
    ip -n wan -6 route get 2001:db8:1::2
    ip -6 route
    ip6tables -S
    ip netns exec lan ping6 -c 2 -W 3 2001:db8:1::1 || :
    ip netns exec wan ping6 -c 2 -W 3 2001:db8:2::1 || :
    ip -n lan -6 neigh
    ip -n wan -6 neigh
    ip -6 neigh
    echo 'FAIL: OpenWrt packet test requires direct forwarding before upgrade' >&2
    exit 1
fi
legacy_install
assert_no_raw_optout
legacy_backup=$(mktemp -d)
cp -p /usr/share/keenproxy/release /etc/keenproxy/token "$legacy_backup"
touch /tmp/check-forwarding

if legacy_upgrade fail >/tmp/legacy-upgrade.log 2>&1; then
    cat /tmp/legacy-upgrade.log
    echo 'FAIL: old installer accepted a candidate without TCP interception' >&2
    exit 1
fi
cat /tmp/legacy-upgrade.log
grep -Fxq 'KeenProxy: traffic interception is not active' /tmp/legacy-upgrade.log
grep -Fxq 'KeenProxy: restoring the previous installation' /tmp/legacy-upgrade.log
test ! -e "$lock"
unchanged_legacy
test ! -e /tmp/forwarding-leak
grep -Fxq 'current v0.14.4' /usr/share/keenproxy/release
cmp "$legacy_backup/release" /usr/share/keenproxy/release
cmp "$legacy/keenproxy-linux-arm64" /usr/bin/keenproxy
cmp "$legacy/keenproxy.openwrt" /etc/init.d/keenproxy
iptables -t nat -C PREROUTING -j KEENPROXY_DNS
assert_no_raw_optout
probe-forwarding open
snapshot_config old

legacy_upgrade success
for attempt in $(seq 1 15); do
    if grep -qx 'schema_version: 2' "$config" && [ ! -e "$lock" ]; then break; fi
    sleep 1
done
grep -qx 'schema_version: 2' "$config"
test ! -e "$lock"
current_digest=$(sha256sum /tmp/legacy-current.yaml)
previous_digest=$(sha256sum /tmp/legacy-previous.yaml)
cmp /tmp/legacy-current.yaml "$config.store/pre-upgrade-${current_digest%% *}.yaml"
cmp /tmp/legacy-previous.yaml "$config.store/pre-upgrade-previous-${previous_digest%% *}.yaml"

# Restart from the v2 root and require previous to load without the legacy sidecar.
rm -f "$config.previous"
/etc/init.d/keenproxy restart
snapshot_config migrated
cmp /tmp/old-config.routing /tmp/migrated-config.routing
cmp /tmp/old-previous.routing /tmp/migrated-previous.routing
assert_no_raw_optout
echo 'OpenWrt: v0.14.4 rollback leaves v1 intact; successful upgrade migrates current and previous after unlock'

cat >/etc/config/firewall <<'UCI'
config defaults
    option flow_offloading '1'
UCI
before=$(cat /var/run/keenproxy/startup-state)
if install v1.2.5; then
    echo 'FAIL: upgrade accepted while OpenWrt flow offloading was enabled' >&2
    exit 1
fi
test "$(cat /var/run/keenproxy/startup-state)" = "$before"
assert_no_raw_optout
uci set 'firewall.@defaults[0].flow_offloading=0'
uci commit firewall
probe-forwarding open

if out=$(install v1.2.4 2>&1); then
    printf '%s\n' "$out"
    echo 'FAIL: candidate unexpectedly started' >&2
    exit 1
fi
if ! printf '%s\n' "$out" | grep -Fxq 'KeenProxy: new service failed to start with routing'; then
    printf '%s\n' "$out"
    echo 'FAIL: candidate did not fail during service start and routing verification' >&2
    exit 1
fi
if ! printf '%s\n' "$out" | grep -Fxq 'KeenProxy: restoring the previous installation'; then
    printf '%s\n' "$out"
    echo 'FAIL: failed candidate startup did not restore the previous release' >&2
    exit 1
fi
test ! -e /tmp/forwarding-leak
assert_no_raw_optout
grep -Fxq 'current v1.2.3' /usr/share/keenproxy/release
grep -Fxq 'previous v0.14.4' /usr/share/keenproxy/release
iptables -t nat -C PREROUTING -j KEENPROXY_DNS
probe-forwarding open

install_marked v1.2.5
test ! -e /tmp/forwarding-leak
assert_raw_optout
grep -Fxq 'current v1.2.5' /usr/share/keenproxy/release
iptables -t nat -C PREROUTING -j KEENPROXY_DNS
probe-forwarding open
/etc/init.d/keenproxy stop
assert_raw_optout
echo 'OpenWrt: procd update and rollback block IPv4/IPv6 forwarding and preserve LAN access'

# Exercise the offline procedure after the final guarded update, without an installer.
test ! -e /var/run/keenproxy/startup-state
test ! -e "$lock"
backup=$(mktemp -d)
mv /etc/keenproxy "$backup/config"
mv /usr/bin/keenproxy "$backup/keenproxy"
mv /etc/init.d/keenproxy "$backup/keenproxy.openwrt"
mv /usr/share/keenproxy/release "$backup/release"
preferences=/usr/share/keenproxy/updates/preferences.json
if [ -f "$preferences" ]; then mv "$preferences" "$backup"; fi
mkdir -m 700 /etc/keenproxy
cp "$backup/config/config.yaml.store/pre-upgrade-${current_digest%% *}.yaml" "$config"
cp "$backup/config/config.yaml.store/pre-upgrade-previous-${previous_digest%% *}.yaml" "$config.previous"
cp -p "$legacy_backup/token" /etc/keenproxy/token
chmod 600 "$config" "$config.previous" /etc/keenproxy/token
cp "$legacy/keenproxy-linux-arm64" /usr/bin/keenproxy
cp "$legacy/keenproxy.openwrt" /etc/init.d/keenproxy
chmod 755 /usr/bin/keenproxy /etc/init.d/keenproxy
cp -p "$legacy_backup/release" /usr/share/keenproxy/release
/usr/bin/keenproxy --dry-run --config "$config" --rule-sets /var/lib/keenproxy/rule-sets >/dev/null
/etc/init.d/keenproxy start
snapshot_config downgraded
cmp /tmp/old-config.routing /tmp/downgraded-config.routing
cmp /tmp/old-previous.routing /tmp/downgraded-previous.routing
status=$("$curl_path.original" -fsS --max-time 5 -H "Authorization: Bearer $token" http://127.0.0.1:8086/api/status)
test "$(printf '%s\n' "$status" | jsonfilter -e '@.build.version')" = v0.14.4
test "$(printf '%s\n' "$status" | jsonfilter -e '@.firewall')" = true
probe-forwarding open
# The answer exists only on the configured WAN resolver; query the LAN address.
ip netns exec wan dnsmasq --conf-file=/dev/null --no-resolv --no-hosts \
    --bind-interfaces --listen-address=198.51.100.2 --pid-file=/tmp/downgrade-dns.pid \
    --host-record=offline-downgrade.test,203.0.113.77
answer=$(ip netns exec lan nslookup -type=A -timeout=2 -retry=1 offline-downgrade.test. 192.0.2.1)
printf '%s\n' "$answer" | grep -Eq '^Address:[[:space:]]+203\.0\.113\.77$'
kill "$(cat /tmp/downgrade-dns.pid)"
unchanged_legacy
cmp "$legacy_backup/release" /usr/share/keenproxy/release
cmp "$backup/config/token" /etc/keenproxy/token
grep -Fxq 'schema_version: 2' "$backup/config/config.yaml"
grep -Fxq 'current v1.2.5' "$backup/release"
grep -Fxq 'previous v1.2.3' "$backup/release"
cmp /tmp/mirror/v1.2.5/keenproxy-linux-arm64 "$backup/keenproxy"
cmp /tmp/mirror/v1.2.5/keenproxy.openwrt "$backup/keenproxy.openwrt"
/etc/init.d/keenproxy stop
echo 'OpenWrt: offline downgrade restores v0.14.4 with both legacy snapshots and LAN DNS forwarding'

# The released v1.1.1 bootstrap is the updater embedded in that release. It
# preserves the stored raw-only opt-out and applies its expected-current update
# without offering a migration preference.
assert_raw_optout
if KEENPROXY_PLATFORM=openwrt sh -s -- --version v1.2.5 --expect-current v0.14.4 \
    --expect-variant full --no-pkg-install <"$legacy111/bootstrap.sh" >/tmp/v111-upgrade.log 2>&1; then :; else
    cat /tmp/v111-upgrade.log
    exit 1
fi
for attempt in $(seq 1 15); do
    if grep -qx 'schema_version: 2' "$config" && [ ! -e "$lock" ]; then break; fi
    sleep 1
done
grep -qx 'schema_version: 2' "$config"
test ! -e "$lock"
grep -Fxq 'current v1.2.5' /usr/share/keenproxy/release
assert_raw_optout
grep -Eq '^active [0-9]+$' /var/run/keenproxy/startup-state
probe-forwarding open
/etc/init.d/keenproxy stop
echo 'PASS: v1.1.1 bootstrap preserves the stored raw opt-out across an update'
