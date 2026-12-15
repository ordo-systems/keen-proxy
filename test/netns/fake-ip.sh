#!/bin/sh
# Reuse the LAN, DNS, HTTP, GeoIP, and tunnel fixtures from run.sh.
set -eu

ss_link=$1
real=203.0.113.80
state=$(mktemp -d /tmp/keenproxy-fake-ip.XXXXXX)
daemon_pid= echo_pid= dns_pid= bind_pid=
cleanup() {
    rc=$?
    trap - EXIT
    if [ "$rc" -ne 0 ]; then tail -30 "$state/daemon.log" "$state/udp.log" "$state/dns.log" /tmp/sbserver.log /tmp/hidden.log >&2 || :; fi
    for pid in $daemon_pid $echo_pid $dns_pid $bind_pid; do
        kill -TERM "$pid" 2>/dev/null || :
        wait "$pid" || :
    done
    ip route del "$real/32" via 198.51.100.2 || rc=1
    exit "$rc"
}
fail() { echo "FAIL: FakeIP: $*" >&2; exit 1; }

# Reach the WAN loopback through a next hop without making it an on-link subnet.
ip route add "$real/32" via 198.51.100.2
trap cleanup EXIT
cat >"$state/config.yaml" <<YAML
lan: {interface: br0}
api: {listen: '127.0.0.1:8086', token_file: '$state/token'}
dns: {listen: '0.0.0.0:5354', upstreams: ['udp://198.51.100.2:5354'], bypass_sources: ['192.168.77.11']}
intercept: {mode: tproxy}
geoip: {file: /tmp/geo.mmdb}
connections:
  - {id: ss, type: link, link: '$ss_link'}
  - {id: vless, type: link, link: 'vless://11111111-2222-3333-4444-555555555555@198.51.100.2:8443?type=tcp'}
groups:
  - {name: Direct by name, target: direct, fake_ip: true, entries: [direct.fake.test, example.test]}
  - {name: Tunnel by name, target: ss, fake_ip: true, entries: [tunnel.fake.test, disabled.fake.test], disabled_entries: [disabled.fake.test]}
  - {name: Tunnel by CIDR, target: ss, entries: ['203.0.113.80/32']}
  - {name: CIDR test name, target: direct, fake_ip: true, entries: [ip-rule.fake.test]}
  - {name: Tunnel by GeoIP, target: vless, countries: [FI]}
networks:
  - {name: LAN, cidr: 192.168.77.0/24, mode: split}
clients:
  - {name: Off device, mac: '02:00:00:00:77:12', ip: 192.168.77.12, mode: off}
YAML

# Let exact, descendant and unrelated names all resolve to eligible real
# addresses, so the answers differ only because of the group opt-in.
ip netns exec wan dnsmasq -k --no-resolv --no-hosts --bind-interfaces \
    --listen-address=198.51.100.2 --port=5354 --local-ttl=60 \
    --address="/fake.test/$real" --address=/example.test/198.51.100.2 \
    --dns-rr=tunnel.fake.test,65,000100 --dns-rr=tunnel.fake.test,64,000100 \
    --dns-rr=unrelated.fake.test,65,000100 --dns-rr=unrelated.fake.test,64,000100 >"$state/dns.log" 2>&1 &
dns_pid=$!

api() {
    endpoint=$1
    shift
    curl --noproxy '*' -fsS -m 10 -H "Authorization: Bearer $(cat "$state/token")" \
        "$@" "http://127.0.0.1:8086/api/$endpoint"
}
start_daemon() {
    /work/keenproxy -config "$state/config.yaml" -rule-sets "$state/rules" \
        -iptables /usr/sbin/iptables -iptables-restore /usr/sbin/iptables-restore -watch 1s >>"$state/daemon.log" 2>&1 &
    daemon_pid=$!
    for i in $(seq 1 50); do
        if [ -s "$state/token" ] && api status 2>/dev/null | grep -q '"firewall":true'; then return; fi
        kill -0 "$daemon_pid" 2>/dev/null || fail 'daemon exited during startup'
        sleep 0.2
    done
    fail 'daemon did not install interception rules'
}
ask_dns() {
    ip netns exec client dig "$1" -b "$2" "${6:-+short}" +time=2 +tries=1 "@$3" "$4" "${5:-A}"
}
eligible_dns() { ask_dns "$1" 192.168.77.10 198.51.100.3 "$2" "${3:-A}" "${4:-+short}"; }

tunnel_count() { grep -c "inbound/$1.*203\.0\.113\.80:$2" /tmp/sbserver.log || :; }
probe_tcp() {
    destination=$1 host=$2 route=$3 probe=$4
    before=$(tunnel_count "$route" 80)
    set --
    if [ -n "$host" ]; then set -- -H "Host: $host"; fi
    ip netns exec client curl --noproxy '*' --interface 192.168.77.10 -fsS -m 5 "$@" \
        "http://$destination/?fake-ip=$probe" >/dev/null || fail "HTTP $probe"
    if [ "$route" = direct ]; then
        grep -q "^198\.51\.100\.1 .*GET /?fake-ip=$probe " /tmp/hidden.log || fail "HTTP $probe did not go direct"
    else
        [ "$(tunnel_count "$route" 80)" -gt "$before" ] || fail "HTTP $probe did not dial $real through $route"
    fi
}

ip netns exec wan python3 -u - "$real" >"$state/udp.log" 2>&1 <<'PY' &
import select, socket, sys

sockets = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2)]
for sock, port in zip(sockets, (3978, 443)):
    sock.bind((sys.argv[1], port))
print("ready")
while True:
    for sock in select.select(sockets, [], [])[0]:
        data, peer = sock.recvfrom(1024)
        sock.sendto(data + b" " + peer[0].encode(), peer)
PY
echo_pid=$!
probe_udp() {
    ip netns exec client python3 - "$@" <<'PY' || fail "UDP $*"
import errno, socket, sys

source, destination, port, expected = sys.argv[1:]
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind((source, 0))
    sock.settimeout(3)
    sock.connect((destination, int(port)))
    sock.sendall(b"raw UDP")
    try:
        reply = sock.recv(1024)
    except OSError as exc:
        assert expected == "reject" and exc.errno == errno.ECONNREFUSED, exc
    else:
        assert expected != "reject" and reply == b"raw UDP " + expected.encode(), reply
PY
}

start_daemon
grep -qx ready "$state/udp.log" || fail 'UDP echo server did not start'
fake_direct=$(eligible_dns +notcp direct.fake.test) || fail 'eligible UDP DNS query'
fake_tunnel=$(eligible_dns +tcp tunnel.fake.test) || fail 'eligible TCP DNS query'
fake_ip_rule=$(eligible_dns +notcp ip-rule.fake.test) || fail 'IP selector DNS query'
python3 - "$fake_direct" "$fake_tunnel" "$fake_ip_rule" <<'PY' || fail 'expected three distinct FakeIPs'
import ipaddress, sys

pool = ipaddress.ip_network("198.18.0.0/15")
assert len(set(sys.argv[1:])) == 3 and all(ipaddress.ip_address(a) in pool for a in sys.argv[1:]), sys.argv[1:]
PY
for transport in +notcp +tcp; do
    [ "$(ask_dns "$transport" 192.168.77.12 192.168.77.1 tunnel.fake.test)" = "$real" ] || fail "Off client received the wrong A record ($transport)"
    [ "$(ask_dns "$transport" 192.168.77.11 198.51.100.3 tunnel.fake.test)" = "$real" ] || fail "DNS bypass source received the wrong A record ($transport)"
    for name in child.direct.fake.test unrelated.fake.test disabled.fake.test; do
        [ "$(eligible_dns "$transport" "$name")" = "$real" ] || fail "$name did not retain its real A record ($transport)"
    done
    for type in HTTPS SVCB; do
        answer=$(eligible_dns "$transport" tunnel.fake.test "$type" +noshort) || fail "selected $type lookup failed ($transport)"
        printf '%s\n' "$answer" | grep -q 'status: NOERROR,' || fail "selected $type lookup did not return NOERROR ($transport)"
        printf '%s\n' "$answer" | grep -q 'ANSWER: 0,' || fail "selected name returned a $type answer ($transport)"
        [ "$(eligible_dns "$transport" unrelated.fake.test "$type")" = "1 ." ] || fail "unselected name lost its $type answer"
    done
done
[ "$(eligible_dns +notcp example.test)" = 198.51.100.2 ] || fail 'eligible client received a synthetic A for a protected endpoint'
echo 'ok   FakeIP synthesizes distinct UDP/TCP A records and preserves real A for excluded sources and protected destinations'

probe_tcp "$fake_direct" tunnel.fake.test direct direct-name
probe_tcp "$fake_tunnel" '' shadowsocks numeric-url
probe_tcp "$fake_tunnel" direct.fake.test shadowsocks misleading-host
probe_tcp "$fake_ip_rule" '' shadowsocks real-cidr
probe_tcp "$real" child.direct.fake.test direct ordinary-suffix
probe_udp 192.168.77.10 "$fake_direct" 3978 198.51.100.1
before_udp=$(tunnel_count shadowsocks 3978)
# A local WAN loopback destination uses that same loopback as its source.
probe_udp 192.168.77.10 "$fake_tunnel" 3978 "$real"
[ "$(tunnel_count shadowsocks 3978)" -gt "$before_udp" ] || fail "UDP did not dial $real through Shadowsocks"
probe_udp 192.168.77.12 "$real" 443 192.168.77.12
probe_udp 192.168.77.10 "$real" 443 reject
probe_udp 192.168.77.10 "$fake_tunnel" 443 reject
echo 'ok   FakeIP controls TCP and ordinary UDP without trusting Host, routes by real CIDR, and rejects UDP/443'

# A rejected lifetime allocation must preserve accepted DNS, traffic and file.
cp "$state/config.yaml" "$state/config-before-rejection.yaml"
api config | python3 -c '
import json, sys

config = json.load(sys.stdin)
config["groups"][0]["entries"].extend(f"new-{i}.fake.test" for i in range(4096))
json.dump(config, sys.stdout)
' >"$state/oversized.json"
http=$(curl --noproxy '*' -sS -m 60 -o "$state/rejected.json" -w '%{http_code}' \
    -H "Authorization: Bearer $(cat "$state/token")" -H 'Content-Type: application/json' \
    -X PUT --data-binary @"$state/oversized.json" "http://127.0.0.1:8086/api/config")
[ "$http" = 422 ] && grep -q '4096 lifetime names' "$state/rejected.json" || fail 'expected actionable capacity rejection'
cmp "$state/config-before-rejection.yaml" "$state/config.yaml" || fail 'rejected Apply changed the saved config'
[ "$(eligible_dns +tcp direct.fake.test)" = "$fake_direct" ] || fail 'rejected Apply lost the accepted DNS generation'
[ "$(eligible_dns +notcp new-0.fake.test)" = "$real" ] || fail 'rejected Apply exposed a draft FakeIP name'
probe_tcp "$fake_tunnel" '' shadowsocks rejected-apply

# Use the same revisioned Apply request as the panel. Keep using the numeric
# addresses until after both lifecycle checks, without asking DNS to reissue them.
api config | python3 -c '
import json, sys

config = json.load(sys.stdin)
config["groups"][0]["target"] = "ss"
config["groups"][1]["target"] = "direct"
del config["groups"][1]["fake_ip"]
del config["groups"][2:4]
json.dump(config, sys.stdout)
' | api config -X PUT -H 'Content-Type: application/json' --data-binary @- >/dev/null || fail 'policy Apply'
probe_tcp "$fake_direct" '' shadowsocks apply-new-tunnel
probe_tcp "$fake_tunnel" '' direct apply-new-direct
probe_tcp "$fake_ip_rule" '' vless apply-real-geoip
[ "$(eligible_dns +tcp tunnel.fake.test)" = "$real" ] || fail 'removed name still gets synthesized after Apply'
for type in HTTPS SVCB; do
    [ "$(eligible_dns +tcp tunnel.fake.test "$type")" = "1 ." ] || fail "removed name lost its $type answer after Apply"
done
echo 'ok   previously issued FakeIPs follow the new domain and real GeoIP policies after Apply without new DNS queries'

kill -TERM "$daemon_pid"
wait "$daemon_pid"
daemon_pid=
# Native OpenWrt can lose derived files from /var on reboot, but not config.
mv "$state/rules" "$state/rules-before-restart"
start_daemon
probe_tcp "$fake_direct" '' shadowsocks restart-tunnel
probe_tcp "$fake_tunnel" '' direct restart-direct
probe_tcp "$fake_ip_rule" '' vless restart-geoip
[ "$(eligible_dns +tcp direct.fake.test)" = "$fake_direct" ] || fail 'DNS changed the persisted FakeIP after restart'
[ "$(eligible_dns +tcp tunnel.fake.test)" = "$real" ] || fail 'removed name still gets synthesized after restart'
echo 'ok   cached FakeIPs and the applied routing policy survive a daemon restart'

book="$state/config.yaml.fake-ip.db"
before=$(sha256sum "$book") || fail 'could not checksum the address book'
[ "$(eligible_dns +tcp direct.fake.test)" = "$fake_direct" ] || fail 'preprovisioned name lost its FakeIP'
[ "$(eligible_dns +notcp unrelated.fake.test)" = "$real" ] || fail 'unrelated lookup did not return its real address'
after=$(sha256sum "$book") || fail 'could not checksum the address book after DNS queries'
[ "$before" = "$after" ] || fail 'ordinary DNS queries changed the FakeIP address book'
echo 'ok   selected and unselected DNS queries leave the FakeIP address book unchanged'

set_group_disabled() {
    api config | python3 -c '
import json, sys

config = json.load(sys.stdin)
config["groups"][0]["disabled"] = sys.argv[1] == "true"
json.dump(config, sys.stdout)
' "$1" | api config -X PUT -H 'Content-Type: application/json' --data-binary @- >/dev/null
}
set_group_disabled true || fail 'could not disable the last FakeIP group'
[ "$(eligible_dns +tcp direct.fake.test)" = "$real" ] || fail 'last disabled group still synthesized an answer'
set_group_disabled false || fail 'could not re-enable the last FakeIP group'
[ "$(eligible_dns +tcp direct.fake.test)" = "$fake_direct" ] || fail 're-enabled group did not reuse its previous FakeIP'
echo 'ok   disabling the last FakeIP group restores real DNS and re-enabling it restores the original address'

# The previous bridge is removed, not just down/up. Keep the name, address
# and link-layer identity while replacing the kernel device (both socket binds).
old_index=$(cat /sys/class/net/br0/ifindex)
old_mac=$(cat /sys/class/net/br0/address)
ip link add br0-next type bridge
ip link set br0-next address "$old_mac"
ip link del br0
ip link set br0-next name br0
ip addr add 192.168.77.1/24 dev br0
ip link set br0 up
ip link set veth-c master br0 up
[ "$(cat /sys/class/net/br0/ifindex)" != "$old_index" ] || fail 'bridge replacement did not change the device index'
for transport in +notcp +tcp; do
    for attempt in $(seq 1 10); do
        rebound=$(eligible_dns "$transport" direct.fake.test 2>/dev/null || :)
        [ "$rebound" != "$fake_direct" ] || break
        sleep 0.2
    done
    [ "$rebound" = "$fake_direct" ] || fail "DNS did not rebind after same-name primary LAN replacement ($transport)"
done
probe_tcp "$fake_direct" '' shadowsocks replacement-lan
echo 'ok   both bound DNS transports and the FakeIP route recover on a same-name primary LAN replacement'

# Four names have ever been provisioned (including example.test, whose
# protected upstream result is not synthesized). Fill all but one lifetime slot.
api config | python3 -c '
import json, sys

config = json.load(sys.stdin)
config["groups"][0]["entries"].extend(f"fill-{i}.fake.test" for i in range(4091))
json.dump(config, sys.stdout)
' | api config -X PUT -H 'Content-Type: application/json' --data-binary @- >/dev/null || fail 'could not fill all but the last address-book slot'

# An unrelated candidate DNS bind conflict happens after the capacity check.
# The failed Apply must not spend that slot or disturb the accepted runtime.
python3 -u - >"$state/occupied-port" <<'PY' &
import signal, socket

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
    listener.bind(("0.0.0.0", 0))
    listener.listen()
    print(listener.getsockname()[1])
    signal.pause()
PY
bind_pid=$!
for attempt in $(seq 1 30); do
    [ ! -s "$state/occupied-port" ] || break
    sleep 0.1
done
[ -s "$state/occupied-port" ] || fail 'DNS bind conflict fixture could not open a port'
cp "$state/config.yaml" "$state/config-before-bind-failure.yaml"
api config | python3 -c '
import json, sys

config = json.load(sys.stdin)
config["groups"][0]["entries"].append("rejected.fake.test")
config["dns"]["listen"] = "0.0.0.0:" + sys.argv[1]
json.dump(config, sys.stdout)
' "$(cat "$state/occupied-port")" >"$state/bind-failure.json"
http=$(curl --noproxy '*' -sS -m 60 -o "$state/rejected-bind.json" -w '%{http_code}' \
    -H "Authorization: Bearer $(cat "$state/token")" -H 'Content-Type: application/json' \
    -X PUT --data-binary @"$state/bind-failure.json" "http://127.0.0.1:8086/api/config")
[ "$http" = 422 ] && grep -q 'address already in use' "$state/rejected-bind.json" || fail 'candidate did not fail at the ordinary DNS bind'
kill -TERM "$bind_pid"
wait "$bind_pid" || :
bind_pid=
cmp "$state/config-before-bind-failure.yaml" "$state/config.yaml" || fail 'DNS bind failure changed the saved config'
[ "$(eligible_dns +tcp direct.fake.test)" = "$fake_direct" ] || fail 'DNS bind failure did not restore the accepted generation'
[ "$(eligible_dns +notcp rejected.fake.test)" = "$real" ] || fail 'DNS bind failure exposed the rejected name'
api config | python3 -c '
import json, sys

config = json.load(sys.stdin)
config["groups"][0]["entries"].append("last.fake.test")
json.dump(config, sys.stdout)
' | api config -X PUT -H 'Content-Type: application/json' --data-binary @- >/dev/null || fail 'failed activation consumed the last address-book slot'
[ "$(eligible_dns +tcp last.fake.test)" = 198.18.16.0 ] || fail 'different name did not receive the last lifetime FakeIP'
echo 'ok   a DNS bind failure leaves the accepted policy and the last unused FakeIP slot intact'

# Keep the two learned addresses off the original participant's veth.
(
    ns=fake-ip-off
    mac=02:00:00:00:77:14
    ip netns add "$ns"
    trap 'ip netns del "$ns"' EXIT
    ip -n wan route add 192.168.77.14/31 via 198.51.100.1
    trap 'rc=$?; ip -n wan route del 192.168.77.14/31 via 198.51.100.1 || rc=1; ip netns del "$ns" || rc=1; exit "$rc"' EXIT
    ip link add veth-fake-off type veth peer name eth0 netns "$ns"
    ip link set veth-fake-off master br0 up
    ip -n "$ns" link set eth0 address "$mac" up
    for source in 192.168.77.14 192.168.77.15; do
        ip -n "$ns" addr add "$source/24" dev eth0
    done
    ip -n "$ns" route add default via 192.168.77.1
    for source in 192.168.77.14 192.168.77.15; do
        ping -c1 -W1 "$source" >/dev/null || fail "could not learn $source on br0"
    done
    awk -v mac="$mac" '
        $3 == "0x2" && $4 == mac && $6 == "br0" { seen[$1] = 1 }
        END { exit !(seen["192.168.77.14"] && seen["192.168.77.15"]) }
    ' /proc/net/arp || fail 'expected two completed ARP rows for the same MAC on br0'

    api config | python3 -c '
import json, sys

config = json.load(sys.stdin)
config["clients"].append({"name": "Learned Off", "mac": sys.argv[1], "mode": "off"})
json.dump(config, sys.stdout)
' "$mac" | api config -X PUT -H 'Content-Type: application/json' --data-binary @- >/dev/null || fail 'learned Off Apply'
    for source in 192.168.77.14 192.168.77.15; do
        uri="/?fake-ip=learned-off-$source"
        ip netns exec "$ns" curl --noproxy '*' --interface "$source" -fsS -m 5 \
            "http://$real$uri" >/dev/null || fail "TCP from learned Off address $source"
        awk -v peer="$source" -v uri="$uri" '$1 == peer && $7 == uri { found=1 } END { exit !found }' \
            /tmp/hidden.log || fail "TCP from learned Off address $source was intercepted"
    done
    [ "$(eligible_dns +notcp direct.fake.test)" = "$fake_direct" ] || fail 'participant lost FakeIP after learned Off Apply'
    for source in 192.168.77.14 192.168.77.15; do
        answer=$(ip netns exec "$ns" dig +notcp +ignore -b "$source" +short +time=2 +tries=1 \
            @192.168.77.1 direct.fake.test A) || fail "DNS from learned Off address $source"
        [ "$answer" = "$real" ] || fail "learned Off address $source received '$answer', want '$real'"
    done
)
echo 'ok   both addresses of one learned Off device bypass TCP and receive real A records while the participant keeps FakeIP'
