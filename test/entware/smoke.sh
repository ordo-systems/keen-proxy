#!/bin/sh
# Exercise the real Entware controller and firewall tools in a disposable router.
set -eu

[ -f /.dockerenv ] && [ -f /work/keenproxy ] && [ -f /work/releases/v0.9.2/SHA256SUMS ] &&
    [ -f /work/releases/v0.14.4/bootstrap.sh ] && [ -f /work/releases/v1.1.1/bootstrap.sh ] ||
    { echo 'Run this scenario with make integration-entware' >&2; exit 1; }

config=/opt/etc/keenproxy/config.yaml
install_lock=/opt/var/lock/keenproxy-install.lock
raw_marker=/opt/share/keenproxy/raw-only
assert_raw_optout() {
    [ -f "$raw_marker" ] && [ ! -L "$raw_marker" ] &&
        printf '1\n' | cmp -s - "$raw_marker"
}
assert_no_raw_optout() {
    [ ! -e "$raw_marker" ] && [ ! -L "$raw_marker" ]
}
. /work/topology.sh

# The update guard must prove that both IPv4 and IPv6 forwarding are blocked.
/opt/sbin/ip6tables --version
/opt/sbin/ip6tables -w -t filter -S
ip addr add 2001:db8:1::1/64 dev kp-lan nodad
ip addr add 2001:db8:2::1/64 dev kp-wan nodad
ip -n lan addr add 2001:db8:1::2/64 dev eth0 nodad
ip -n wan addr add 2001:db8:2::2/64 dev eth0 nodad
ip -n lan -6 route add default via 2001:db8:1::1
ip -n wan -6 route add default via 2001:db8:2::1
echo 1 >/proc/sys/net/ipv6/conf/all/forwarding

mkdir -p /opt/etc/keenproxy
cat >/opt/etc/keenproxy/config.yaml <<'YAML'
lan: {interface: kp-lan}
api: {listen: '127.0.0.1:8086', token_file: /opt/etc/keenproxy/token}
dns: {listen: '127.0.0.1:5354', upstreams: ['udp://198.51.100.2:53']}
intercept: {mode: redirect}
YAML

cp -R /work/releases /tmp/mirror
for tag in v1.2.4 v1.2.5; do
    dir=/tmp/mirror/$tag
    mkdir -p "$dir"
    cp /work/keenproxy "$dir/keenproxy-linux-arm64"
    cp /work/tools/S99keenproxy /work/tools/install.sh "$dir"
    if [ "$tag" = v1.2.4 ]; then
        cat >"$dir/keenproxy-linux-arm64" <<'SH'
#!/bin/sh
case "$1" in
    -dry-run) exec /work/keenproxy "$@" ;;
    -startup-state-protocol) exec /work/keenproxy "$@" ;;
    *) touch /tmp/candidate-launched; exit 42 ;;
esac
SH
    fi
    (cd "$dir" && sha256sum keenproxy-linux-arm64 S99keenproxy install.sh >SHA256SUMS)
done

cat >/tmp/observe-bootstrap.sh <<'SH'
set -eu
probe() { ip netns exec lan ping -n -c 1 -W 1 "$1" >/dev/null; }
# Preserve the shipped bootstrap's staging and checksum checks with local assets.
curl() {
    while [ "$#" -gt 0 ]; do
        case "$1" in
            https://*/releases/download/*) src=${1#*/releases/download/} ;;
            -o) shift; out=$1 ;;
        esac
        shift
    done
    cp "/tmp/mirror/$src" "$out"
}
install_lock=/opt/var/lock/keenproxy-install.lock
legacy_unchanged() {
    [ -d "$install_lock" ] &&
        cmp /tmp/config-v1.yaml /opt/etc/keenproxy/config.yaml &&
        cmp /tmp/previous-v1.yaml /opt/etc/keenproxy/config.yaml.previous &&
        [ ! -e /opt/etc/keenproxy/config.yaml.store ]
}
service_active() {
    grep -Fxq "active $(cat /var/run/keenproxy/pid)" /var/run/keenproxy/startup-state
}
# The old bootstrap ignores lock cleanup errors, so record the observation
# before letting it release the real lock. On rollback its old service is up.
rmdir() {
    if [ "$#" = 1 ] && [ "$1" = "$install_lock" ] && [ -n "${EXPECT_AT_UNLOCK:-}" ]; then
        if grep -Fxq "current $EXPECT_AT_UNLOCK" /opt/share/keenproxy/release &&
            service_active && legacy_unchanged; then
            touch "/tmp/legacy-at-unlock-$EXPECT_AT_UNLOCK"
        else
            echo 'FAIL: expected active release and unchanged legacy files at installer unlock' >&2
        fi
    fi
    command rmdir "$@"
}
# Sample the stopped window before delegating to the unmodified controller.
sh() {
    if [ "$#" = 2 ] && [ "$1" = /opt/etc/init.d/S99keenproxy ] && [ "$2" = start ] &&
        [ -n "${KP_REQUIRE_RAW_MARKER:-}" ]; then
        [ -f /opt/share/keenproxy/raw-only ] && [ ! -L /opt/share/keenproxy/raw-only ] &&
            printf '1\n' | cmp -s - /opt/share/keenproxy/raw-only ||
            { echo 'FAIL: explicit --raw did not persist its opt-out before service start' >&2; return 1; }
    fi
    if [ "$#" = 2 ] && [ "$1" = /opt/etc/init.d/S99keenproxy ] &&
        [ "$2" = start ] && [ -f /tmp/check-forwarding ]; then
        # Rollback restores the controller shipped with the previous release.
        cmp -s "$1" "/tmp/mirror/$(awk '$1 == "current" {print $2}' /opt/share/keenproxy/release)/S99keenproxy" ||
            { echo 'FAIL: controller does not match the installed release' >&2; return 1; }
        if [ -e /var/run/keenproxy/pid ] || probe 198.51.100.2 || probe 2001:db8:2::2; then
            touch /tmp/forwarding-leak
            echo 'FAIL: gap has a stale daemon or direct WAN reachability' >&2
            return 1
        fi
        probe 192.0.2.1 && probe 2001:db8:1::1 || return 1
        printf '%s\n' 'Guarded startup: WAN IPv4/IPv6 blocked, router reachable from LAN.'
        printf '%s\n' start >> /tmp/guarded-starts
    fi
    /opt/bin/sh "$@" || return $?
    if [ "$#" = 2 ] && [ "$1" = /opt/etc/init.d/S99keenproxy ] && [ "$2" = start ] &&
        [ -n "${EXPECT_AT_UNLOCK:-}" ] && grep -Fxq 'current v1.2.5' /opt/share/keenproxy/release; then
        service_active || return 1
        # Give an active daemon time to try migration while the installer is still locked.
        sleep 2
        legacy_unchanged || return 1
        token=$(cat /opt/etc/keenproxy/token) || return 1
        command curl -fsS --max-time 5 -H "Authorization: Bearer $token" \
            http://127.0.0.1:8086/api/status | grep -q '"config_migration_pending":true' || return 1
        if [ "$EXPECT_AT_UNLOCK" = v0.14.4 ]; then
            # Fail the shipped bootstrap's routing readiness check, not preflight
            # or process startup. The live candidate has installed this jump.
            /opt/sbin/iptables -w -t nat -D PREROUTING -j KEENPROXY_TCP || return 1
            touch /tmp/candidate-readiness-fault || return 1
        fi
    fi
}
export KEENPROXY_PLATFORM=entware KEENPROXY_PREFIX=/opt
. "${SMOKE_BOOTSTRAP:-/work/tools/bootstrap.sh}"
SH

bootstrap() { /opt/bin/sh /tmp/observe-bootstrap.sh "$@"; }
install() { bootstrap --raw --version "$1"; }
install_marked() (
    export KP_REQUIRE_RAW_MARKER=1
    bootstrap --raw --version "$1"
)
stock_install() {
    SMOKE_BOOTSTRAP=/tmp/mirror/v0.14.4/bootstrap.sh bootstrap --version "$@"
}
wait_for_migration() {
    attempts=15
    until grep -Fxq 'schema_version: 2' "$config" && [ ! -e "$install_lock" ]; do
        [ "$attempts" -gt 0 ] ||
            { echo 'FAIL: configuration did not migrate after installer unlock' >&2; return 1; }
        attempts=$((attempts - 1))
        sleep 1
    done
}
assert_ready() {
    grep -Fxq "current $1" /opt/share/keenproxy/release
    grep -Eq '^active [0-9]+$' /var/run/keenproxy/startup-state
    /opt/bin/sh /opt/etc/init.d/S99keenproxy status
    ip netns exec lan ping -n -c 2 -W 2 198.51.100.2
    ip netns exec lan ping -n -c 2 -W 2 2001:db8:2::2
}

install_marked v0.9.2
assert_raw_optout
assert_ready v0.9.2
touch /tmp/check-forwarding
if install v1.2.4; then
    echo 'FAIL: broken candidate unexpectedly started' >&2
    exit 1
fi
test -f /tmp/candidate-launched
test ! -e /tmp/forwarding-leak
test "$(wc -l </tmp/guarded-starts)" -eq 2
assert_raw_optout
assert_ready v0.9.2
install_marked v1.2.5
test ! -e /tmp/forwarding-leak
test "$(wc -l </tmp/guarded-starts)" -eq 3
assert_raw_optout
assert_ready v1.2.5

# Entware tools alone must not authorize firmware loading on Docker's kernel.
IFS= read -r token </opt/etc/keenproxy/token
endpoint=http://127.0.0.1:8086/api/diagnostics/kernel-modules
code=$(curl -sS --max-time 5 -o /dev/null -w '%{http_code}' -X PUT \
    -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
    -d '{"enabled":true}' "$endpoint/guard/autoload")
test "$code" = 409
test ! -e /opt/etc/keenproxy/config.yaml.autoload-guard
echo 'PASS: Entware without Keenetic firmware rejects autoload enrollment'

# A valid OpenWrt draft must not replace the live Entware rules or saved YAML.
wait_for_migration
cp /opt/etc/keenproxy/config.yaml /tmp/pre-scope.yaml
code=$(curl -sS --max-time 5 -o /tmp/scope-rejection -w '%{http_code}' -X PUT \
    -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
    --data-binary @- http://127.0.0.1:8086/api/config <<'JSON'
{
  "lan": {"interface": "kp-lan", "wan": "kp-wan"},
  "api": {"listen": "127.0.0.1:8086", "token_file": "/opt/etc/keenproxy/token"},
  "dns": {"listen": "127.0.0.1:5354", "upstreams": ["udp://198.51.100.2:53"]},
  "intercept": {"mode": "tproxy"},
  "openwrt_scope": {"ingress":"kp-lan","group":"Work","dns_listen":"192.0.2.1:15354","dns_upstream":"udp://10.77.0.53","tcp_port":18082,"reply_mark":12},
  "connections": [{"id":"corporate","name":"Corporate","type":"singbox","outbound":{"type":"direct","bind_interface":"oc-work"}}],
  "groups": [{"name":"Work","target":"corporate","entries":["work.example","10.77.0.80/32"]}]
}
JSON
)
cat /tmp/scope-rejection
test "$code" = 422
grep -Fq 'openwrt_scope requires nftables and the OpenWrt fw4 table' /tmp/scope-rejection
cmp /tmp/pre-scope.yaml /opt/etc/keenproxy/config.yaml
/opt/sbin/iptables -t nat -C PREROUTING -j KEENPROXY_DNS
ip netns exec lan ping -n -c 1 -W 2 198.51.100.2
echo 'PASS: OpenWrt scope rejected without disrupting Entware'
/opt/bin/sh /opt/etc/init.d/S99keenproxy stop
assert_raw_optout
printf '%s\n' 'PASS: Entware S99keenproxy update and rollback with real IPv4/IPv6 packets'

# Start another upgrade with the released 0.14.4 bootstrap and real ARM64 daemon.
rm -f /tmp/check-forwarding
bootstrap --uninstall
assert_no_raw_optout
rm -rf "$config.store"
cat >/tmp/config-v1.yaml <<'YAML'
# Legacy snapshot, including formatting the downgrade backup must preserve.
schema_version: 1
lan: {interface: kp-lan, wan: kp-wan}
api: {listen: '127.0.0.1:8086', token_file: /opt/etc/keenproxy/token}
# LAN DNS REDIRECT targets the ingress address rather than loopback.
dns: {listen: '192.0.2.1:5354', upstreams: ['udp://198.51.100.2:53']}
intercept: {mode: redirect}
connections: []
networks: []
clients: []
groups:
  - name: Current
    target: direct
    entries: [current.example.test, 203.0.113.10/32, disabled.example.test]
    disabled_entries: [disabled.example.test]
    preset: {id: smoke, version: original, base: [excluded.example.test, disabled.example.test]}
  - {name: Empty, target: direct}
YAML
sed 's/Current/Previous/; s/current\.example/previous.example/; s/:53'\''/:54'\''/' \
    /tmp/config-v1.yaml > /tmp/previous-v1.yaml
cp /tmp/config-v1.yaml "$config"
cp /tmp/previous-v1.yaml "$config.previous"
stock_install v0.14.4
assert_no_raw_optout
assert_ready v0.14.4
legacy=/tmp/mirror/v0.14.4
legacy_backup=$(mktemp -d)
cp -p /opt/share/keenproxy/release /opt/etc/keenproxy/token "$legacy_backup"
old_pid=$(cat /var/run/keenproxy/pid)
IFS= read -r token </opt/etc/keenproxy/token
config_url=http://127.0.0.1:8086/api/config
config_api() { curl -fsS --max-time 5 -H "Authorization: Bearer $token" "$@"; }
config_api "$config_url" > /tmp/legacy-current.json
config_api "$config_url/previous" > /tmp/legacy-previous.json

if EXPECT_AT_UNLOCK=v0.14.4 stock_install v1.2.5 --expect-current v0.14.4 --expect-variant full \
    > /tmp/legacy-rollback.log 2>&1; then
    echo 'FAIL: stock bootstrap accepted the candidate without the TCP jump' >&2
    exit 1
fi
cat /tmp/legacy-rollback.log
grep -Fxq 'KeenProxy: traffic interception is not active' /tmp/legacy-rollback.log
test -f /tmp/candidate-readiness-fault
test -f /tmp/legacy-at-unlock-v0.14.4
test ! -e "$install_lock"
test ! -e "$config.store"
cmp /tmp/config-v1.yaml "$config"
cmp /tmp/previous-v1.yaml "$config.previous"
cmp /tmp/mirror/v0.14.4/keenproxy-linux-arm64 /opt/bin/keenproxy
cmp /tmp/mirror/v0.14.4/S99keenproxy /opt/etc/init.d/S99keenproxy
test "$old_pid" != "$(cat /var/run/keenproxy/pid)"
assert_no_raw_optout
assert_ready v0.14.4

EXPECT_AT_UNLOCK=v1.2.5 stock_install v1.2.5 --expect-current v0.14.4 --expect-variant full
test -f /tmp/legacy-at-unlock-v1.2.5
assert_no_raw_optout
wait_for_migration
config_api http://127.0.0.1:8086/api/status > /tmp/migration-status.json
if grep -q '"config_migration_pending":true' /tmp/migration-status.json; then
    echo 'FAIL: migration is still pending after the durable root commit' >&2
    exit 1
fi
grep -Eq '^previous: [0-9a-f]{64}$' "$config"
current_digest=$(sha256sum /tmp/config-v1.yaml)
previous_digest=$(sha256sum /tmp/previous-v1.yaml)
cmp /tmp/config-v1.yaml "$config.store/pre-upgrade-${current_digest%% *}.yaml"
cmp /tmp/previous-v1.yaml "$config.store/pre-upgrade-previous-${previous_digest%% *}.yaml"

# Restart from disk rather than checking only the already assembled live config.
/opt/bin/sh /opt/etc/init.d/S99keenproxy restart
assert_ready v1.2.5
config_api "$config_url" > /tmp/migrated-current.json
config_api "$config_url/previous" > /tmp/migrated-previous.json
config_api "$config_url/yaml" > /tmp/portable.yaml
grep -Fxq 'schema_version: 2' /tmp/portable.yaml
config_api -H 'Content-Type: application/yaml' --data-binary @/tmp/portable.yaml \
    "$config_url/import" > /tmp/portable.json
python3 - <<'PY'
import json


def snapshot(name):
    with open(f"/tmp/{name}.json") as stream:
        config = json.load(stream)
    config.pop("revision", None)
    assert config["schema_version"] == 1
    return config


for name in ("current", "previous"):
    legacy = snapshot(f"legacy-{name}")
    assert [group["name"] for group in legacy["groups"]] == [name.title(), "Empty"]
    assert snapshot(f"migrated-{name}") == legacy, f"{name} snapshot changed during migration"
assert snapshot("portable") == snapshot("migrated-current"), "portable backup changed the config"
PY
echo 'PASS: v0.14.4 bootstrap preserves v1 during rollback and migrates only after successful unlock'

# Exercise the offline procedure with the same released assets, without a bootstrap.
/opt/bin/sh /opt/etc/init.d/S99keenproxy stop
test ! -e /var/run/keenproxy/pid
test ! -e "$install_lock"
backup=$(mktemp -d)
mv /opt/etc/keenproxy "$backup/config"
mv /opt/bin/keenproxy /opt/etc/init.d/S99keenproxy /opt/share/keenproxy/release "$backup"
preferences=/opt/var/lib/keenproxy/updates/preferences.json
if [ -f "$preferences" ]; then mv "$preferences" "$backup"; fi
mkdir -m 700 /opt/etc/keenproxy
cp "$backup/config/config.yaml.store/pre-upgrade-${current_digest%% *}.yaml" "$config"
cp "$backup/config/config.yaml.store/pre-upgrade-previous-${previous_digest%% *}.yaml" "$config.previous"
cp -p "$legacy_backup/token" /opt/etc/keenproxy/token
chmod 600 "$config" "$config.previous" /opt/etc/keenproxy/token
cp "$legacy/keenproxy-linux-arm64" /opt/bin/keenproxy
cp "$legacy/S99keenproxy" /opt/etc/init.d/S99keenproxy
chmod 755 /opt/bin/keenproxy /opt/etc/init.d/S99keenproxy
cp -p "$legacy_backup/release" /opt/share/keenproxy/release
/opt/bin/keenproxy --dry-run --config "$config" --rule-sets /opt/var/lib/keenproxy/rule-sets >/dev/null
/opt/bin/sh /opt/etc/init.d/S99keenproxy start
assert_ready v0.14.4
config_api http://127.0.0.1:8086/api/status | python3 -c '
import json, sys
status = json.load(sys.stdin)
assert status["build"]["version"] == "v0.14.4", status["build"]
assert status["firewall"] is True, "interception is inactive"
'
# The answer exists only on the configured WAN resolver; query the LAN address.
ip netns exec wan dnsmasq --conf-file=/dev/null --no-resolv --no-hosts \
    --bind-interfaces --listen-address=198.51.100.2 --pid-file=/tmp/downgrade-dns.pid \
    --host-record=offline-downgrade.test,203.0.113.77
answer=$(ip netns exec lan dig +short +time=2 +tries=1 @192.0.2.1 offline-downgrade.test. A)
test "$answer" = 203.0.113.77
kill "$(cat /tmp/downgrade-dns.pid)"
cmp /tmp/config-v1.yaml "$config"
cmp /tmp/previous-v1.yaml "$config.previous"
test ! -e "$config.store"
cmp "$legacy_backup/release" /opt/share/keenproxy/release
cmp "$backup/config/token" /opt/etc/keenproxy/token
grep -Fxq 'schema_version: 2' "$backup/config/config.yaml"
grep -Fxq 'current v1.2.5' "$backup/release"
/opt/bin/sh /opt/etc/init.d/S99keenproxy stop
echo 'PASS: offline downgrade restores v0.14.4 with both legacy snapshots and LAN DNS forwarding'

# The actual v1.1.1 bootstrap is the updater embedded in that release. Its
# expected-current update stays raw and cannot record a migration preference.
assert_no_raw_optout
if (
    export SMOKE_BOOTSTRAP=/tmp/mirror/v1.1.1/bootstrap.sh
    bootstrap --version v1.2.5 --expect-current v0.14.4 --expect-variant full --no-pkg-install
) >/tmp/v111-upgrade.log 2>&1; then
    :
else
    cat /tmp/v111-upgrade.log
    exit 1
fi
assert_no_raw_optout
wait_for_migration
assert_ready v1.2.5
grep -Fxq 'current v1.2.5' /opt/share/keenproxy/release

# The supporting raw worker keeps the legacy expected-current form without
# --raw and must not record or clear a migration preference.
if bootstrap --version v1.2.5 --expect-current v1.2.5 --expect-variant full --no-pkg-install \
    >/tmp/legacy-worker.log 2>&1; then
    :
else
    cat /tmp/legacy-worker.log
    exit 1
fi
assert_no_raw_optout
grep -Fxq 'current v1.2.5' /opt/share/keenproxy/release
assert_ready v1.2.5
/opt/bin/sh /opt/etc/init.d/S99keenproxy stop
echo 'PASS: v1.1.1 bootstrap keeps an expected-current update raw without an opt-out'
echo 'PASS: legacy expected-current raw worker does not change the migration preference'

# The later AdGuard fixture tests the candidate's live Apply, not the legacy API.
mv /opt/etc/keenproxy "$backup/downgraded-config"
mv "$backup/config" /opt/etc/keenproxy
mv "$backup/keenproxy" /opt/bin/keenproxy
mv "$backup/S99keenproxy" /opt/etc/init.d/S99keenproxy
mv "$backup/release" /opt/share/keenproxy/release
if [ -f "$backup/preferences.json" ]; then mv "$backup/preferences.json" "$preferences"; fi

/work/keenproxy-detour-test -test.list '^TestPlatformNativeDetourTraffic$' | grep -qx TestPlatformNativeDetourTraffic
KP_PLATFORM_IPTABLES=/opt/sbin/iptables KP_PLATFORM_IPTABLES_RESTORE=/opt/sbin/iptables-restore \
    /work/keenproxy-detour-test -test.run '^TestPlatformNativeDetourTraffic$' -test.v

# The update scenario is stopped, so DNS port 53 and TCP port 18085 are free.
/work/keenproxy-detour-test -test.list '^TestPlatformNativeECHRouting$' | grep -qx TestPlatformNativeECHRouting
output=$(KP_PLATFORM_IPTABLES=/opt/sbin/iptables KP_PLATFORM_IPTABLES_RESTORE=/opt/sbin/iptables-restore \
    /work/keenproxy-detour-test -test.run '^TestPlatformNativeECHRouting$' -test.v 2>&1) || {
    printf '%s\n' "$output"
    exit 1
}
printf '%s\n' "$output"
printf '%s\n' "$output" | grep -q '^--- PASS: TestPlatformNativeECHRouting'
sh /work/udp-ports.sh Entware /opt/sbin/iptables /opt/sbin/iptables-restore

# Reuse the real DoH fixture after releasing the update topology's addresses.
ip netns del lan
ip netns del wan
timeout -k 5s 120s sh /work/adguard.sh entware
