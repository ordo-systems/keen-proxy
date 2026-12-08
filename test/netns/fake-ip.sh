#!/bin/sh
# Reuse the LAN, DNS, HTTP, GeoIP, and tunnel fixtures from run.sh.
set -eu

ss_link=$1
real=203.0.113.80
state=$(mktemp -d /tmp/keenproxy-fake-ip.XXXXXX)
daemon_pid= echo_pid=
cleanup() {
    rc=$?
    trap - EXIT
    if [ "$rc" -ne 0 ]; then tail -30 "$state/daemon.log" "$state/udp.log" /tmp/sbserver.log /tmp/hidden.log >&2 || :; fi
    for pid in $daemon_pid $echo_pid; do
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
dns: {fake_ip: true, listen: '0.0.0.0:5354', upstreams: ['udp://198.51.100.2:53'], bypass_sources: ['192.168.77.11']}
intercept: {mode: tproxy}
geoip: {file: /tmp/geo.mmdb}
connections:
  - {id: ss, type: link, link: '$ss_link'}
  - {id: vless, type: link, link: 'vless://11111111-2222-3333-4444-555555555555@198.51.100.2:8443?type=tcp'}
groups:
  - {name: Direct by name, target: direct, entries: [direct.fake.test]}
  - {name: Tunnel by name, target: ss, entries: [tunnel.fake.test]}
  - {name: Tunnel by CIDR, target: ss, entries: ['203.0.113.80/32']}
  - {name: Tunnel by GeoIP, target: vless, countries: [FI]}
networks:
  - {name: LAN, cidr: 192.168.77.0/24, mode: split}
clients:
  - {name: Off device, mac: '02:00:00:00:77:12', ip: 192.168.77.12, mode: off}
YAML

api() {
    endpoint=$1
    shift
    curl --noproxy '*' -fsS -m 10 -H "Authorization: Bearer $(cat "$state/token")" \
        "$@" "http://127.0.0.1:8086/api/$endpoint"
}
start_daemon() {
    /work/keenproxy -config "$state/config.yaml" -rule-sets "$state/rules" \
        -iptables /usr/sbin/iptables -iptables-restore /usr/sbin/iptables-restore >>"$state/daemon.log" 2>&1 &
    daemon_pid=$!
    for i in $(seq 1 50); do
        if [ -s "$state/token" ] && api status 2>/dev/null | grep -q '"firewall":true'; then return; fi
        kill -0 "$daemon_pid" 2>/dev/null || fail 'daemon exited during startup'
        sleep 0.2
    done
    fail 'daemon did not install interception rules'
}
ask_dns() {
    ip netns exec client dig "$1" -b "$2" +short +time=2 +tries=1 "@$3" "$4" A
}
eligible_dns() { ask_dns "$1" 192.168.77.10 198.51.100.3 "$2"; }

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
done
[ "$(eligible_dns +notcp example.test)" = 198.51.100.2 ] || fail 'eligible client received a synthetic A for a protected endpoint'
echo 'ok   FakeIP synthesizes distinct UDP/TCP A records and preserves real A for excluded sources and protected destinations'

probe_tcp "$fake_direct" tunnel.fake.test direct direct-name
probe_tcp "$fake_tunnel" '' shadowsocks numeric-url
probe_tcp "$fake_tunnel" direct.fake.test shadowsocks misleading-host
probe_tcp "$fake_ip_rule" '' shadowsocks real-cidr
probe_udp 192.168.77.10 "$fake_direct" 3978 198.51.100.1
before_udp=$(tunnel_count shadowsocks 3978)
# A local WAN loopback destination uses that same loopback as its source.
probe_udp 192.168.77.10 "$fake_tunnel" 3978 "$real"
[ "$(tunnel_count shadowsocks 3978)" -gt "$before_udp" ] || fail "UDP did not dial $real through Shadowsocks"
probe_udp 192.168.77.12 "$real" 443 192.168.77.12
probe_udp 192.168.77.10 "$real" 443 reject
probe_udp 192.168.77.10 "$fake_tunnel" 443 reject
echo 'ok   FakeIP controls TCP and ordinary UDP without trusting Host, routes by real CIDR, and rejects UDP/443'

# Use the same revisioned Apply request as the panel. Keep using the numeric
# addresses until after both lifecycle checks, without asking DNS to reissue them.
api config | python3 -c '
import json, sys

config = json.load(sys.stdin)
config["groups"][0]["target"] = "ss"
config["groups"][1]["target"] = "direct"
del config["groups"][2]
json.dump(config, sys.stdout)
' | api config -X PUT -H 'Content-Type: application/json' --data-binary @- >/dev/null || fail 'policy Apply'
probe_tcp "$fake_direct" '' shadowsocks apply-new-tunnel
probe_tcp "$fake_tunnel" '' direct apply-new-direct
probe_tcp "$fake_ip_rule" '' vless apply-real-geoip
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
echo 'ok   cached FakeIPs and the applied routing policy survive a daemon restart'
