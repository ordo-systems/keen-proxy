#!/bin/sh
# Run real interception tests inside isolated network namespaces.
# make integration supplies /work/keenproxy in a privileged disposable container.
#
#   client (192.168.77.10) --br0-- router (this namespace) --veth-- wan (198.51.100.2)
#
# There is no router NAT. WAN return routes allow direct traffic only from
# the DNS bypass source and the PC used to test explicit SOCKS sessions.
set -eu

KEENPROXY=/work/keenproxy
fail() { echo "FAIL: $*"; exit 1; }
ok() { echo "ok   $*"; }

update-alternatives --set iptables /usr/sbin/iptables-legacy >/dev/null 2>&1 || true
echo 1 >/proc/sys/net/ipv4/ip_forward
# Test routed IPv4 hooks, not the host kernel's optional bridge L2 shim.
# Some hosts inherit this enabled in new namespaces; a bridged datagram then
# hits the TPROXY rule but never reaches its socket. This write is test-local.
if [ -e /proc/sys/net/bridge/bridge-nf-call-iptables ]; then
	echo 0 >/proc/sys/net/bridge/bridge-nf-call-iptables
fi

# --- Isolated LAN/router/WAN topology
ip netns add client
ip netns add wan
ip link add br0 type bridge && ip addr add 192.168.77.1/24 dev br0 && ip link set br0 up
ip link add veth-c type veth peer name eth0 netns client
ip link set veth-c master br0 up
ip -n client addr add 192.168.77.10/24 dev eth0
ip -n client addr add 192.168.77.11/24 dev eth0 # DNS forwarder source
ip -n client addr add 192.168.77.12/24 dev eth0 # application that opens its own SOCKS session
ip -n client addr add 192.168.77.13/24 dev eth0 # isolate the simultaneous TCP REDIRECT flows in ss
ip -n client link set eth0 up && ip -n client link set lo up
ip -n client route add default via 192.168.77.1
ip link add veth-w type veth peer name eth0 netns wan
ip addr add 198.51.100.1/24 dev veth-w && ip link set veth-w up
ip -n wan addr add 198.51.100.2/24 dev eth0
ip -n wan addr add 198.51.100.3/24 dev eth0 # ordinary site; .2 hosts DNS and tunnel servers
ip -n wan addr add 198.51.100.4/24 dev eth0 # Steam: reachable directly, but mapped to Finland by GeoIP
ip -n wan addr add 198.51.100.5/24 dev eth0 # DNS fallback: RU, direct without a rule
ip -n wan addr add 198.51.100.6/24 dev eth0 # SOCKS endpoint shared by the router profile and the application
ip -n wan addr add 198.51.100.7/24 dev eth0
ip -n wan addr add 198.51.100.8/24 dev eth0
ip -n wan link set eth0 up && ip -n wan link set lo up
ip -n wan route add 192.168.77.11/32 via 198.51.100.1
ip -n wan route add 192.168.77.12/32 via 198.51.100.1

# --- Synthetic internet: controlled DNS and HTTP targets
ECH_RDATA=$(python3 /work/test/netns/ech-client.py rr)
ip netns exec wan dnsmasq -k --no-resolv --no-hosts --listen-address=198.51.100.2,198.51.100.3 --bind-interfaces \
	--local-ttl=5 --address=/fallback.test/198.51.100.5 --address=/unrelated.test/198.51.100.5 \
	--host-record=first-udp.cold.test,198.51.100.7,30 --host-record=first-tcp.cold.test,198.51.100.8,30 \
	--host-record=direct.fake.test,tunnel.fake.test,ip-rule.fake.test,203.0.113.80,60 \
	--host-record=example.com,198.51.100.2,60 \
	--dns-rr="fallback.test,65,$ECH_RDATA" --dns-rr="unrelated.test,65,$ECH_RDATA" \
	--address=/example.test/198.51.100.2 --address=/ads.test/198.51.100.2 --log-queries --log-facility=/tmp/dnsmasq.log &
ip netns exec wan python3 -u -m http.server 80 --bind 198.51.100.3 >/tmp/http.log 2>&1 &
ip netns exec wan python3 -u -m http.server 80 --bind 198.51.100.4 >/tmp/steam.log 2>&1 &
ip netns exec wan python3 -u -m http.server 80 --bind 198.51.100.5 >/tmp/fallback-http.log 2>&1 &
ip netns exec wan python3 -u -m http.server 80 --bind 198.51.100.7 >/tmp/first-udp-http.log 2>&1 &
ip netns exec wan python3 -u -m http.server 80 --bind 198.51.100.8 >/tmp/first-tcp-http.log 2>&1 &
# Hidden targets exist only inside the WAN namespace and have no router route.
# Reaching them proves use of the configured tunnel server.
ip -n wan addr add 203.0.113.80/32 dev lo
ip -n wan addr add 203.0.113.81/32 dev lo
ip -n wan addr add 203.0.113.82/32 dev lo
ip netns exec wan python3 -u -m http.server 80 --bind 203.0.113.80 >/tmp/hidden.log 2>&1 &
ip netns exec wan python3 -u -m http.server 80 --bind 203.0.113.81 >/tmp/hidden2.log 2>&1 &
ip netns exec wan python3 -u -m http.server 80 --bind 203.0.113.82 >/tmp/socks-http.log 2>&1 &
cat >/tmp/server.json <<'JSON'
{
  "log": {"level": "info"},
  "inbounds": [
    {"type": "shadowsocks", "listen": "198.51.100.2", "listen_port": 8388, "method": "aes-128-gcm", "password": "test-pass"},
    {"type": "vless", "listen": "198.51.100.2", "listen_port": 8443, "users": [{"uuid": "11111111-2222-3333-4444-555555555555"}]},
    {"type": "socks", "listen": "198.51.100.6", "listen_port": 1080}
  ],
  "outbounds": [{"type": "direct"}]
}
JSON
ip netns exec wan /work/sbserver /tmp/server.json >/tmp/sbserver.log 2>&1 &
# The primary server starts offline to exercise failover before recovery.
cat >/tmp/server-main.json <<'JSON'
{
  "log": {"level": "info"},
  "inbounds": [{"type": "shadowsocks", "listen": "198.51.100.2", "listen_port": 8389, "method": "aes-128-gcm", "password": "test-pass"}],
  "outbounds": [{"type": "direct"}]
}
JSON
sleep 1

# --- Establish the negative control before enabling interception
if ip netns exec client curl -s -m 3 -o /dev/null http://198.51.100.3/; then
	fail "HTTP must fail without keenProxy (no NAT)"
fi
ok "client HTTP fails without keenProxy"

/work/mkgeo /tmp/geo.mmdb 198.51.100.0/24=RU 198.51.100.4/32=FI 203.0.113.0/24=FI
SS="ss://$(printf 'aes-128-gcm:test-pass' | base64 | tr -d '=\n')@198.51.100.2:8388"
SS_MAIN="ss://$(printf 'aes-128-gcm:test-pass' | base64 | tr -d '=\n')@198.51.100.2:8389"
cat >/tmp/config.yaml <<YAML
lan: {interface: br0}
dns: {listen: "0.0.0.0:5354", upstreams: ["udp://198.51.100.2:53"], fallback: "127.0.0.1:53", bypass_sources: ["192.168.77.11"]}
intercept: {mode: redirect}
geoip: {file: /tmp/geo.mmdb}
connections:
  - {id: ss, type: link, link: "$SS"}
  - {id: vless, type: link, link: "vless://11111111-2222-3333-4444-555555555555@198.51.100.2:8443?type=tcp"}
  - {id: main, name: Main, type: link, link: "$SS_MAIN", fallback: vless}
  - {id: socks, type: link, link: "socks5://198.51.100.6:1080"}
failover: {url: "http://203.0.113.80/", interval: 1, down_after: 2, up_after: 3}
groups:
  - {name: Advertising, target: block, entries: ["ads.test"]}
  - {name: All except Russia, target: ss, countries: [RU], except: true}
  - {name: Via VLESS, target: vless, entries: ["hidden.test"]}
  - {name: First DNS connection, target: vless, entries: ["cold.test"]}
  - {name: SOCKS endpoint via VPN, target: vless, entries: ["198.51.100.6/32"]}
  - {name: Console traffic via SOCKS, target: socks, entries: ["203.0.113.82/32"]}
  - {name: Steam direct, target: direct, entries: ["steam.test"]}
  - {name: With fallback, target: main, entries: ["backup.test"]}
networks:
  - {name: LAN, cidr: 192.168.77.0/24, mode: split}
YAML

# Seed the #264 upgrade check before any Apply can mark ingress as strict.
sed -e 's/^intercept: {mode: redirect}$/intercept: {mode: tproxy}/' \
	-e 's/cidr: 192\.168\.77\.0\/24, mode: split/cidr: 192.168.0.0\/16, mode: split/' \
	/tmp/config.yaml >/tmp/wan-264-legacy.yaml

start_main() {
	$KEENPROXY -config "${1:-/tmp/config.yaml}" -rule-sets "${2:-/tmp/rule-sets}" -watch 1s \
		-iptables /usr/sbin/iptables -iptables-restore /usr/sbin/iptables-restore >>/tmp/keenproxy.log 2>&1 &
	KPID=$!
}
start_main
for i in $(seq 1 50); do
	iptables -t nat -C PREROUTING -j KEENPROXY_TCP 2>/dev/null && break
	kill -0 $KPID 2>/dev/null || { cat /tmp/keenproxy.log; fail "keenProxy exited"; }
	sleep 0.2
done
iptables -t nat -C PREROUTING -j KEENPROXY_TCP 2>/dev/null || { cat /tmp/keenproxy.log; fail "interception rules were not installed"; }
ok "keenProxy started with interception rules installed"

# --- Intercept UDP/TCP DNS to any destination and block a selected domain
a=$(ip netns exec client dig +short +time=2 +tries=1 @8.8.8.8 example.test A)
[ "$a" = "198.51.100.2" ] || fail "DNS UDP: '$a'"
ok "UDP DNS intercepted (our frontend answered a query to 8.8.8.8)"
a=$(ip netns exec client dig +tcp +short +time=2 +tries=1 @8.8.8.8 example.test A)
[ "$a" = "198.51.100.2" ] || fail "DNS TCP: '$a'"
ok "TCP DNS intercepted"
a=$(ip netns exec client dig -b 192.168.77.10 +short +time=2 +tries=1 @192.168.77.1 x.ads.test A)
[ "$a" = "0.0.0.0" ] || fail "blocking: '$a'"
ok "blocked domain → 0.0.0.0"
for transport in +notcp +tcp; do
	# .3 is not a tunnel endpoint; it has no destination bypass in the firewall.
	name="bypass-${transport#+}.ads.test"
	a=$(ip netns exec client dig "$transport" -b 192.168.77.11 +short +time=2 +tries=1 @198.51.100.3 "$name" A)
	[ "$a" = "198.51.100.2" ] || fail "DNS bypass ($transport): '$a'"
	grep -Fq "query[A] $name from 192.168.77.11" /tmp/dnsmasq.log || fail "DNS bypass ($transport) did not reach WAN directly"
	a=$(ip netns exec client dig "$transport" -b 192.168.77.10 +short +time=2 +tries=1 @198.51.100.3 "$name" A)
	[ "$a" = "0.0.0.0" ] || fail "DNS interception for other clients ($transport): '$a'"
done
ok "DNS bypass permits UDP/TCP port 53 only for the configured source"
r=$(ip netns exec client curl --interface 192.168.77.11 -s -m 5 -o /dev/null -w '%{http_code}' http://198.51.100.3/)
[ "$r" = "200" ] && grep -q '^198.51.100.1 ' /tmp/http.log || fail "DNS bypass must not exempt HTTP"
ok "DNS bypass source still uses TCP application interception"

# --- Prove TCP forwarding through sing-box
ip netns exec client curl -s -m 5 -o /dev/null http://198.51.100.3/ || { cat /tmp/keenproxy.log; fail "HTTP through keenProxy"; }
grep -q '^198.51.100.1 ' /tmp/http.log || fail "server must see the router address: $(cat /tmp/http.log)"
ok "client HTTP passed through sing-box (server sees 198.51.100.1)"

# An explicit SOCKS session from the PC must use the VPN group, while the
# router's separate dial to that same SOCKS server still carries the console.
ip netns exec client curl -fsS -m 5 -o /dev/null http://203.0.113.82/ || fail "console route through SOCKS"
grep -q 'inbound/socks.*203.0.113.82:80' /tmp/sbserver.log || fail "console did not use the SOCKS profile"
if grep -q 'inbound/vless.*198.51.100.6:1080' /tmp/sbserver.log; then
	fail "the console's router-originated SOCKS dial unexpectedly used VLESS"
fi
ip netns exec client curl --interface 192.168.77.12 --socks5 198.51.100.6:1080 -fsS -m 5 -o /dev/null \
	http://203.0.113.80/ || fail "PC could not use SOCKS"
grep -q 'inbound/vless.*198.51.100.6:1080' /tmp/sbserver.log || {
	cat /tmp/sbserver.log
	fail "PC reached the SOCKS endpoint without its configured VPN"
}
ok "PC reaches the configured SOCKS endpoint via VPN; console still uses the SOCKS profile"

# --- Hidden targets require the tunnel server in the WAN namespace
ip netns exec client curl -s -m 5 -o /dev/null http://203.0.113.80/ || { cat /tmp/keenproxy.log /tmp/sbserver.log; fail "Shadowsocks: restricted site is unavailable"; }
grep -q 'inbound/shadowsocks.*203.0.113.80' /tmp/sbserver.log || { cat /tmp/sbserver.log; fail "connection did not arrive through Shadowsocks"; }
ok "all-except-Russia group routed the restricted site through Shadowsocks"
# Sniffed HTTP Host selects VLESS; address .81 is absent from explicit groups.
ip netns exec client curl -s -m 5 -o /dev/null -H 'Host: hidden.test' http://203.0.113.81/ || { cat /tmp/keenproxy.log /tmp/sbserver.log; fail "domain-based VLESS route"; }
grep -q 'inbound/vless.*203.0.113.81' /tmp/sbserver.log || { cat /tmp/sbserver.log; fail "connection did not arrive through VLESS"; }
ok "explicit domain wins over country: hidden.test used VLESS instead of Shadowsocks"
# Explicit domain routing precedes country rules within a routed policy.
# The same address without a hostname takes the country-selected tunnel.
ip netns exec client curl -s -m 5 -o /dev/null -H 'Host: steam.test' http://198.51.100.4/ || { cat /tmp/keenproxy.log; fail "Steam direct"; }
grep -q '^198.51.100.1 ' /tmp/steam.log || { cat /tmp/steam.log; fail "Steam must connect directly (server sees the router)"; }
ip netns exec client curl -s -m 5 -o /dev/null http://198.51.100.4/ || { cat /tmp/keenproxy.log; fail "Finnish address without a domain"; }
grep -q 'inbound/shadowsocks.*198.51.100.4' /tmp/sbserver.log || { cat /tmp/sbserver.log; fail "Finnish address without a domain must use Shadowsocks"; }
ok "outside-Russia tunnel with Steam direct: steam.test used direct, the same IP without a domain used Shadowsocks"

# --- The live tracker must account for bytes on each selected outbound
TOKEN=$(cat /opt/etc/keenproxy/token)
STATS=$(curl -s -m 5 -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8086/api/stats)
echo "$STATS" | python3 -c '
import json, sys
s = json.load(sys.stdin)
o = {x["tag"]: x for x in s["outbounds"] or []}
assert o.get("ss", {}).get("down_total", 0) > 0, o.get("ss")
assert o.get("vless", {}).get("down_total", 0) > 0, o.get("vless")
assert o.get("direct", {}).get("down_total", 0) > 0, o.get("direct")
' || { echo "$STATS"; fail "statistics did not count tunnel traffic"; }
HOSTS=$(curl -s -m 5 -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8086/api/stats/hosts?tag=vless")
echo "$HOSTS" | grep -q '203.0.113.81\|hidden.test' || { echo "$HOSTS"; fail "host is missing from the VLESS traffic table"; }
ok "statistics API counted ss/vless/direct bytes and listed the VLESS host"

# --- Read process counters after two procfs samples.
for attempt in $(seq 1 12); do
    STATS=$(curl -fsS -m 5 -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8086/api/stats)
    if echo "$STATS" | python3 -c '
import json, sys
process = json.load(sys.stdin)["system"].get("process", {})
sys.exit(not (process.get("rss_bytes", 0) > 0 and 0 <= process.get("cpu", -1) <= 100))
'; then
        break
    fi
    [ "$attempt" -lt 12 ] || fail "KeenProxy CPU or RSS is missing from live statistics"
    sleep 1
done
ok "statistics API reported live KeenProxy CPU and RSS"

# --- Verify route explanations, audit events and on-disk journal export
ROUTES=$(curl -s -m 5 -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8086/api/journal/routes?limit=200")
echo "$ROUTES" | python3 -c '
import json, sys
e = json.load(sys.stdin)["entries"]
def find(host, out):
    for x in e:
        if x["host"] == host and x["outbound"] == out:
            return x
    raise SystemExit("missing record %s → %s: %s" % (host, out, [(x["host"], x["outbound"], x["rule"]) for x in e]))
assert find("steam.test", "direct")["rule"] == "network «LAN»: group «Steam direct»", find("steam.test", "direct")
assert find("hidden.test", "vless")["rule"] == "network «LAN»: group «Via VLESS»", find("hidden.test", "vless")
ss = find("198.51.100.4", "ss")
assert ss["rule"] == "network «LAN»: group «All except Russia» (all except RU)", ss
assert ss["client"].startswith("192.168.77.10:"), ss
' || { echo "$ROUTES" | head -c 3000; fail "routing journal"; }
AUDIT=$(curl -s -m 5 -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8086/api/journal/audit")
echo "$AUDIT" | grep -q 'Start keenProxy' || { echo "$AUDIT"; fail "startup audit record is missing"; }
curl -s -m 5 -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8086/api/journal/routes/export?since=1h" | grep -q 'steam.test.*Steam direct' || fail "journal export"
ok "journal: Steam direct and country routes, startup audit and export"

# --- Two live TCP flows sharing the same client IP and port need different REDIRECT ports.
ip netns exec client python3 - "$$" <<'PY' || fail "same-source TCP REDIRECT"
from http.client import HTTPResponse
import socket
import subprocess
import sys
import time

source = "192.168.77.13"
with socket.socket() as first, socket.socket() as second:
    for sock in (first, second):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.settimeout(5)
    first.bind((source, 0))
    second.bind(first.getsockname())
    first.connect(("198.51.100.3", 80))
    second.connect(("198.51.100.4", 80))

    # Inspect the router's accepting sockets while both clients are still open.
    command = ["nsenter", "-t", sys.argv[1], "-n", "ss", "-Htn", "state", "established",
               "src", "192.168.77.1", "and", "dst", source]
    for _ in range(20):
        rows = subprocess.check_output(command, text=True, timeout=2).splitlines()
        if len(rows) >= 2:
            break
        time.sleep(0.05)
    ports = {int(row.split()[-2].rsplit(":", 1)[1]) for row in rows}
    assert len(rows) == len(ports) == 2 and all(7901 <= port <= 7932 for port in ports), rows
    print("     translated TCP destination ports:", *sorted(ports))

    for sock, target, host in ((first, "redirect-first", "198.51.100.3"), (second, "redirect-second", "steam.test")):
        sock.sendall(f"GET /?{target} HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
    for sock in (first, second):
        with HTTPResponse(sock) as response:
            response.begin()
            assert response.status == 200, (sock.getpeername(), response.status)
PY
grep -q '^198\.51\.100\.1 .*"GET /?redirect-first ' /tmp/http.log &&
	grep -q '^198\.51\.100\.1 .*"GET /?redirect-second ' /tmp/steam.log ||
	fail "shared-source flows did not reach their respective HTTP destinations"
ok "TCP REDIRECT keeps same-source flows distinct and reaches both destinations"

# --- DNS fallback: preview is isolated; a live rule-set reload changes routing.
api_get() { curl -fsS -m 5 -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8086/api/$1"; }
api_post() { curl -fsS -m 10 -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d "$2" "http://127.0.0.1:8086/api/$1"; }

# Remove the exception through the same configuration endpoint the panel uses.
api_get config | python3 -c 'import json,sys; c=json.load(sys.stdin); del c["dns"]["bypass_sources"]; print(json.dumps(c))' >/tmp/dns-no-bypass.json
curl -fsS -m 10 -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
	--data-binary @/tmp/dns-no-bypass.json http://127.0.0.1:8086/api/config >/dev/null || fail "clear DNS bypass"
for transport in +notcp +tcp; do
	a=$(ip netns exec client dig "$transport" -b 192.168.77.11 +short +time=2 +tries=1 @198.51.100.3 x.ads.test A)
	[ "$a" = "0.0.0.0" ] || fail "DNS interception not restored on Apply ($transport): '$a'"
done
ok "clearing DNS bypass through Apply restores UDP/TCP interception"

# Local records override a block group, own every record type, and leave other
# names alone. Removing them through Apply restores the previous policy.
api_get config | python3 -c 'import json,sys; c=json.load(sys.stdin); c["dns"]["records"]=[{"name":"nas.home.arpa","ip":"192.168.77.1"},{"name":"*.ads.test","ip":"192.168.77.11"}]; print(json.dumps(c))' >/tmp/dns-records.json
curl -fsS -m 10 -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
	--data-binary @/tmp/dns-records.json http://127.0.0.1:8086/api/config >/dev/null || fail "apply local DNS records"
for transport in +notcp +tcp; do
	a=$(ip netns exec client dig "$transport" +short +time=2 +tries=1 @8.8.8.8 NAS.home.arpa A)
	[ "$a" = "192.168.77.1" ] || fail "exact local DNS record ($transport): '$a'"
	a=$(ip netns exec client dig "$transport" +short +time=2 +tries=1 @8.8.8.8 a.b.ads.test A)
	[ "$a" = "192.168.77.11" ] || fail "wildcard local DNS record ($transport): '$a'"
	a=$(ip netns exec client dig "$transport" +short +time=2 +tries=1 @8.8.8.8 ads.test A)
	[ "$a" = "0.0.0.0" ] || fail "wildcard covered its own suffix ($transport): '$a'"
	for type in AAAA TYPE65; do
		a=$(ip netns exec client dig "$transport" +time=2 +tries=1 @8.8.8.8 nas.home.arpa "$type")
		printf '%s\n' "$a" | grep -q 'status: NOERROR' && printf '%s\n' "$a" | grep -q 'ANSWER: 0' ||
			fail "local DNS record $type ($transport): '$a'"
	done
done
api_get config | python3 -c 'import json,sys; c=json.load(sys.stdin); del c["dns"]["records"]; print(json.dumps(c))' >/tmp/dns-no-records.json
curl -fsS -m 10 -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
	--data-binary @/tmp/dns-no-records.json http://127.0.0.1:8086/api/config >/dev/null || fail "remove local DNS records"
a=$(ip netns exec client dig +short +time=2 +tries=1 @8.8.8.8 a.b.ads.test A)
[ "$a" = "0.0.0.0" ] || fail "removed local DNS record still answers: '$a'"
ok "local DNS records answer LAN clients until removed through Apply"

# The background resolver knows only cold.test, not either of these names.
# Use a distinct fresh address per transport and make exactly one connection.
first_dns_connection() {
	transport=$1
	name=$2
	want=$3
	answer=$(ip netns exec client dig "$transport" +noall +answer +stats +time=2 +tries=1 @192.168.77.1 "$name" A)
	address=$(printf '%s\n' "$answer" | awk '$4 == "A" {print $5}')
	[ "$address" = "$want" ] || fail "fresh DNS answer for $name: '$answer'"
	ip netns exec client curl -fsS -m 3 --http1.0 -H 'Host:' "http://$address/" >/dev/null ||
		fail "first IP-only connection after DNS lookup for $name"
	api_get 'journal/routes?limit=200' | python3 -c '
import json,sys
flows=[e for e in json.load(sys.stdin)["entries"] if e.get("ip")==sys.argv[1]]
assert len(flows)==1 and flows[0]["outbound"]=="vless" and "DNS" in flows[0]["rule"], flows
' "$address" || fail "fresh address did not take the selected DNS route on its first connection"
	ok "first $transport DNS fallback for $name ($(printf '%s\n' "$answer" | sed -n 's/^;; Query time: //p'))"
}
first_dns_connection +notcp first-udp.cold.test 198.51.100.7
first_dns_connection +tcp first-tcp.cold.test 198.51.100.8

api_post domains/resolve '{"names":["fallback.test"],"preview":true}' >/tmp/dns-preview.json
api_get domains | python3 -c 'import json,sys; assert not any(r["name"]=="fallback.test" for r in json.load(sys.stdin)["records"])' || fail "preview changed active cache"
ech_dns() { ip netns exec client dig "$3" +short +time=2 +tries=1 @192.168.77.1 "$1" "$2"; }
before=$(ech_dns fallback.test HTTPS +notcp)
case "$before" in *' ech='*) ;; *) fail "ECH missing before adding the domain rule: $before";; esac
api_get config | python3 -c 'import json,sys; c=json.load(sys.stdin);c["groups"].append({"name":"DNS reserve","target":"vless","entries":["fallback.test"]});print(json.dumps(c))' >/tmp/dns-config.json
curl -fsS -m 10 -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' --data-binary @/tmp/dns-config.json http://127.0.0.1:8086/api/config >/dev/null || fail "DNS group apply"
api_post domains/resolve '{"names":["fallback.test"]}' >/dev/null
dns_routed() {
 api_get 'journal/routes?limit=200' | python3 -c 'import json,sys; assert any(x.get("ip")=="198.51.100.5" and x["outbound"]=="vless" and "DNS" in x["rule"] for x in json.load(sys.stdin)["entries"])' 2>/dev/null
}
for i in $(seq 1 20); do
 ip netns exec client curl -s -m 2 --http1.0 -H 'Host:' http://198.51.100.5/ >/dev/null || true
 dns_routed && break
 sleep 0.1
done
dns_routed || { cat /tmp/keenproxy.log; fail "no-SNI DNS fallback"; }
ip netns exec client curl -fsS -m 3 -H 'Host: unrelated.test' http://198.51.100.5/ >/dev/null
api_get 'journal/routes?limit=200' | python3 -c 'import json,sys; assert any(x["host"]=="unrelated.test" and x["outbound"]=="direct" for x in json.load(sys.stdin)["entries"])' || fail "shared IP overrode Host"
for transport in +notcp +tcp; do
	target=$(ech_dns fallback.test HTTPS "$transport")
	other=$(ech_dns unrelated.test HTTPS "$transport")
	[ "$target" = '1 .' ] || fail "routed domain did not preserve HTTPS record without ECH ($transport): $target"
	[ "$other" = "$before" ] || fail "unrelated domain lost ECH ($transport): $other"
done
for name in fallback.test unrelated.test; do
	address=$(ech_dns "$name" A +notcp)
	[ "$address" = "198.51.100.5" ] || fail "$name no longer resolves to the shared address"
	answer=$(ech_dns "$name" HTTPS +notcp)
	ip netns exec client python3 /work/test/netns/ech-client.py "$name" "$address" "$answer"
done
api_get 'journal/routes?limit=200' | python3 -c '
import json,sys
entries=json.load(sys.stdin)["entries"]
assert any(x["host"]=="fallback.test" and x["outbound"]=="vless" and "DNS IP fallback" not in x["rule"] for x in entries), entries[:6]
assert any(x["host"]=="public.ech.test" and x["outbound"]=="direct" for x in entries), entries[:6]
' || fail "HTTPS DNS policy did not separate TLS routes at a shared address"
ok "DNS HTTPS: configured domain SNI routes through VLESS, unrelated ECH stays direct"
# The live resolver renews this answer. Reject its UDP queries so the last
# positive answer has to expire, rather than replacing it with an empty answer.
iptables -I OUTPUT -d 198.51.100.2 -p udp --dport 53 -j REJECT
dns_expired() {
 api_get domains | python3 -c 'import json,sys; r=next(r for r in json.load(sys.stdin)["records"] if r["name"]=="fallback.test"); assert r.get("error") and r.get("had_addresses") and not r["addresses"]' 2>/dev/null
}
for i in $(seq 1 35); do
 sleep 0.2
 dns_expired && break
done
dns_expired || fail "last positive answer did not expire after DNS became unavailable"
expired_direct() {
 ip netns exec client curl -fsS -m 3 --http1.0 -H 'Host:' http://198.51.100.5/ >/dev/null
 api_get 'journal/routes?limit=200' | python3 -c 'import json,sys; r=[x for x in json.load(sys.stdin)["entries"] if x.get("ip")=="198.51.100.5" and x.get("host")=="198.51.100.5"]; assert r and r[0]["outbound"]=="direct"' 2>/dev/null
}
for i in $(seq 1 15); do expired_direct && break; sleep 0.2; done
expired_direct || fail "expired DNS still routes"
iptables -D OUTPUT -d 198.51.100.2 -p udp --dport 53 -j REJECT
ok "DNS reserve: preview isolated, no-SNI via VLESS, readable Host direct, TTL expiry removed route"

# --- Simulate firmware removing an interception jump; the watchdog repairs it
iptables -t nat -D PREROUTING -j KEENPROXY_TCP
for i in $(seq 1 25); do
	iptables -t nat -C PREROUTING -j KEENPROXY_TCP 2>/dev/null && break
	sleep 0.2
done
iptables -t nat -C PREROUTING -j KEENPROXY_TCP 2>/dev/null || fail "watchdog did not restore the removed jump"
first=$(iptables -t nat -S PREROUTING | awk '/^-A PREROUTING -j KEENPROXY_(TCP|DNS)$/ { print $4; exit }')
[ "$first" = "KEENPROXY_TCP" ] || fail "watchdog regression must exercise TCP before DNS"
a=$(ip netns exec client dig +tcp -b 192.168.77.10 +short +time=2 +tries=1 @198.51.100.3 watchdog.ads.test A) || fail "TCP DNS query after watchdog repair"
[ "$a" = "0.0.0.0" ] || fail "TCP DNS after watchdog repair: '$a'"
ip netns exec client curl -s -m 5 -o /dev/null http://198.51.100.3/ || fail "HTTP after recovery"
ok "watchdog restored the TCP jump before DNS; both HTTP and TCP DNS still work"
curl -s -m 5 -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8086/api/journal/audit?actor=watchdog" | grep -q 'Interception rules restored' || fail "watchdog audit record is missing"
# A direct connection to a closed port must produce an engine error record.
ip netns exec client curl -s -m 3 -o /dev/null http://198.51.100.3:81/ || true
SYS=""
for i in $(seq 1 25); do
	SYS=$(curl -s -m 5 -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8086/api/journal/system?source=sing-box")
	echo "$SYS" | grep -q '"source":"sing-box"' && break
	sleep 0.2
done
echo "$SYS" | grep -q '"source":"sing-box"' || { echo "$SYS"; tail -20 /tmp/keenproxy.log; fail "sing-box journal is not collected"; }
ok "audit records watchdog repairs and sing-box errors reach the system journal"
api_get 'journal/audit?actor=watchdog' | python3 -c 'import json,sys; events=[e for e in json.load(sys.stdin)["entries"] if e.get("action")=="Interception rules restored"]; assert any(e.get("firewall",{}).get("outcome")=="restored" and e["firewall"].get("trigger")=="watchdog" and e["firewall"].get("duration_ms",-1)>=0 and e["firewall"]["before"]["table"]=="nat" and e["firewall"]["before"]["chain"]=="PREROUTING" and e["firewall"]["before"]["target"]=="KEENPROXY_TCP" and e["firewall"]["before"]["exit_code"]==1 and "after" not in e["firewall"] for e in events)' || fail "verified watchdog repair evidence is missing"
ok "watchdog records the missing jump and verifies recovery"


# --- Fail over from the offline primary, then recover after the up hysteresis
api() { curl -s -m 5 -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8086$1"; }
waitfor() { # API path, pattern, seconds
	for i in $(seq 1 $(($3 * 5))); do
		api "$1" | grep -q "$2" && return 0
		sleep 0.2
	done
	api "$1"; tail -20 /tmp/keenproxy.log; return 1
}
# Schedule a request and verify its host, actual outbound and route explanation.
route_is() {
	ip netns exec client curl -s -m 5 -o /dev/null -H 'Host: backup.test' http://203.0.113.80/ || fail "backup.test is unavailable"
	api "/api/journal/routes?limit=20" | python3 -c '
import json, sys
out, note = sys.argv[1], sys.argv[2]
e = [x for x in json.load(sys.stdin)["entries"] if x["host"] == "backup.test"][0]
assert e["outbound"] == out and note in e["rule"], e
' "$1" "$2" || fail "backup.test must use $1"
}
waitfor "/api/journal/audit?target=main" 'Switch to fallback' 10 || fail "did not switch to fallback"
waitfor "/api/status" '"main":{"active":"vless"' 2 || fail "status does not show fallback"
route_is vless "fallback: «Main» is unavailable"
ok "primary unavailable: traffic uses fallback VLESS, confirmed by audit and routing journal"
ip netns exec wan /work/sbserver /tmp/server-main.json >/tmp/sbserver-main.log 2>&1 &
waitfor "/api/journal/audit?target=main" 'Return to primary' 15 || fail "did not return to primary"
route_is main "group «With fallback»"
grep -q 'inbound/shadowsocks.*203.0.113.80' /tmp/sbserver-main.log || fail "primary server did not receive the connection"
ok "primary recovered and traffic returned after up_after"

# --- DNS guard must also catch TCP already redirected into a local inbound.
ip netns exec wan python3 -u -m http.server 853 --bind 198.51.100.3 >/tmp/dot-guard.log 2>&1 &
sleep 1
ip netns exec client curl -fsS -m 3 http://198.51.100.3:853/ >/dev/null || fail "853 baseline"
# A separate forwarding rule must not inherit the local listener exception.
forward_853() {
	iptables -t nat "$1" PREROUTING -i br0 -s 192.168.77.11 -d 198.51.100.3 -p tcp --dport 53 \
		-j DNAT --to-destination 198.51.100.3:853
}
forward_853 -I
ip netns exec client curl --interface 192.168.77.11 -fsS -m 3 http://198.51.100.3:53/ >/dev/null || fail "forwarded 53-to-853 baseline"
api_get config | python3 -c 'import json,sys;c=json.load(sys.stdin);c["dns"].update(block_encrypted=True,listen="0.0.0.0:853");print(json.dumps(c))' >/tmp/guard-config.json
curl -fsS -m 10 -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' --data-binary @/tmp/guard-config.json http://127.0.0.1:8086/api/config >/dev/null || fail "guard apply"
if ip netns exec client curl -fsS -m 3 http://198.51.100.3:853/ >/dev/null 2>&1; then fail "DoT guard bypassed by TCP redirect"; fi
if ip netns exec client curl --interface 192.168.77.11 -fsS -m 3 http://198.51.100.3:53/ >/dev/null 2>&1; then fail "DNS guard allowed forwarded 53-to-853 DNAT"; fi
forward_853 -D
api_get config/previous | python3 -c 'import json,sys;assert not json.load(sys.stdin)["dns"].get("block_encrypted",False)' || fail "previous YAML backup"
for transport in +notcp +tcp; do
	a=$(ip netns exec client dig "$transport" +short +time=2 +tries=1 @8.8.8.8 example.test A) || fail "DNS redirect to local port 853 ($transport)"
	[ "$a" = "198.51.100.2" ] || fail "DNS redirect to local port 853 ($transport): '$a'"
	if ip netns exec client dig "$transport" +short +time=2 +tries=1 @192.168.77.1 -p 853 example.test A >/dev/null 2>&1; then
		fail "DNS guard allowed a direct query to local port 853 ($transport)"
	fi
done
dig +short +time=2 +tries=1 @127.0.0.1 -p 853 example.test A | grep -q '198.51.100.2' || fail "guard blocked own DNS"
ok "DNS guard blocks client port 853 but permits UDP/TCP DNS redirected from 53 to the local listener"

# --- Activation is applied through the real API without deleting profiles or references.
# Register cleanup before creating this phase's uniquely owned temporary directory.
ACTIVATION_TMP=""
activation_cleanup() {
	if [ -n "$ACTIVATION_TMP" ]; then
		rm -rf "$ACTIVATION_TMP"
		[ ! -e "$ACTIVATION_TMP" ] || fail "activation temporary files remain"
	fi
}
trap activation_cleanup 0
trap 'exit 1' 1 2 15
ACTIVATION_TMP=$(mktemp -d /tmp/keenproxy-activation.XXXXXX)
api_get config >"$ACTIVATION_TMP/baseline.json"
curl -fsS -m 10 -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/octet-stream' \
	--data-binary '{"version":1,"entries":[{"type":"domain_suffix","value":"*.suffix-test"},{"type":"domain_suffix","value":"resource-off.test","disabled":true}]}' \
	'http://127.0.0.1:8086/api/resources/preview?format=json' >"$ACTIVATION_TMP/resources.json" || fail "resource preview"
api_get config | cmp -s "$ACTIVATION_TMP/baseline.json" - || fail "resource preview changed applied configuration"
resource_http() {
	ip netns exec client curl -fsS -m 3 -H "Host: $1" http://198.51.100.3/ >/dev/null 2>&1
}
# These scenarios intentionally build each draft from the same baseline.
# Authorize its replacement against the currently applied revision.
apply_snapshot() (
	revision=$(api_get config | python3 -c 'import json,sys; print(json.load(sys.stdin)["revision"])') || return 1
	draft=$(python3 -c 'import json,sys; c=json.load(sys.stdin); c["revision"]=sys.argv[1]; print(json.dumps(c))' "$revision") || return 1
	if response=$(printf '%s\n' "$draft" | curl --fail-with-body -sS -m 15 -X PUT \
		-H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
		--data-binary @- --write-out '\n%{http_code}' http://127.0.0.1:8086/api/config); then
		return 0
	else
		rc=$?
	fi
	if [ "$rc" = 22 ]; then
		# Authenticated Apply errors can include raw local file or profile data.
		# Print only a fixed diagnosis, never the request or free-form API text.
		printf '%s\n' "$response" | python3 -c '
import json, re, sys
body, _, status = sys.stdin.read().rstrip("\n").rpartition("\n")
status = status if re.fullmatch(r"[45][0-9]{2}", status) else "unknown"
try:
    error = json.loads(body).get("error", "")
except (AttributeError, ValueError):
    error = ""
detail = error.casefold() if isinstance(error, str) else ""
restart_deferred = "engine restart deferred: live traffic appeared"
hints = (
    restart_deferred,
    "native SRS file is missing or damaged",
    "native SRS activation requires completed startup recovery",
    "configuration could not be applied; rollback failed",
    "prepare runtime topology snapshot",
    "preflight TPROXY policy routing",
    "native nftables preflight",
    "iptables migration preflight",
    "configuration revision is stale",
    "address already in use",
    "address not available",
    "context deadline exceeded",
    "iptables-restore",
    "lan.confirmed_lans",
    "invalid configuration",
)
reason = next((hint for hint in hints if hint.casefold() in detail),
              "unrecognized API reason (response omitted)")
print(f"Apply failed (HTTP {status}): {reason}")

if sys.argv[1] == "geo-off":
    # Audit has no request correlation, so this is historical only. An API
    # decode rejection or an engine restart deferral has no new Apply event.
    last_stage = "unknown"
    latest = {}
    if status != "400" and reason != restart_deferred:
        try:
            with open("/tmp/journal/audit.jsonl", encoding="utf-8") as audit:
                for line in audit:
                    event = json.loads(line)
                    if isinstance(event, dict) and event.get("actor") == "user" and event.get("target") == "config":
                        latest = event
        except (OSError, ValueError, RecursionError):
            latest = {}
    if latest.get("result") == "error" and latest.get("action") in ("Configuration apply failed", "Configuration rejected"):
        details = latest.get("details")
        if isinstance(details, str):
            for label in (
                "sing-box apply", "DNS listener", "compile configuration",
                "publish rule sets", "prepare runtime topology snapshot",
                "interception rules", "apply interception configuration",
                "iptables migration preflight",
            ):
                if details == label or details.startswith((label + ": ", label + "; ", label + " (from ")):
                    last_stage = label
                    break

    # Match the socket error, but report only fixture addresses and ports.
    transport = endpoint = "unknown"
    bind = re.search(
        r"(?:^|: )listen (tcp[46]?|udp[46]?) (0\.0\.0\.0|127\.0\.0\.1|192\.168\.77\.1|198\.51\.100\.1|\[::1?\])?:"
        r"([0-9]{1,5}): bind: address already in use(?:\n|$)", detail,
    )
    if bind:
        port = int(bind[3])
        if port in (5354, 853) or (bind[1].startswith("tcp") and 7901 <= port <= 7932):
            transport = bind[1]
            address = bind[2] or "unknown"
            endpoint = f"{address}:{port}"
    else:
        bind = re.search(
            r"(?:^|: )listen for tcp interception on port ([0-9]{1,5}): address already in use(?:\n|$)", detail,
        )
        if bind and 7901 <= int(bind[1]) <= 7932:
            transport, endpoint = "tcp", f"unknown:{int(bind[1])}"
    print(f"Geo-off Apply diagnostic: stage=unknown; last_config_audit_stage={last_stage}"
          f" (historical/unverified); transport={transport}; endpoint={endpoint}")
' "${1:-}" >&2 2>/dev/null && return "$rc"
	fi
	if [ "${1:-}" = geo-off ]; then
		echo "Geo-off Apply diagnostic: stage=unknown; last_config_audit_stage=unknown (historical/unverified); transport=unknown; endpoint=unknown" >&2 || :
	fi
	return "$rc"
)
python3 - "$ACTIVATION_TMP/baseline.json" "$ACTIVATION_TMP/resources.json" "$ACTIVATION_TMP" <<'PY'
import json, pathlib, sys
config = json.load(open(sys.argv[1]))
preview = json.load(open(sys.argv[2]))
assert preview["valid"], preview
entries = preview["list"]["entries"]
assert [entry["value"] for entry in entries] == ["suffix-test", "resource-off.test"], entries
preset = {
    "id": "imported-list", "name": "Imported resources",
    "entries": [entry["value"] for entry in entries],
    "disabled_entries": [entry["value"] for entry in entries if entry.get("disabled")],
}
root = pathlib.Path(sys.argv[3])
config["local_presets"] = [preset]
(root / "local.json").write_text(json.dumps(config))
config["groups"].append({k: v for k, v in preset.items() if k != "id"} | {"target": "block"})
(root / "group.json").write_text(json.dumps(config))
PY
apply_snapshot <"$ACTIVATION_TMP/local.json" || fail "local preset apply"
resource_http child.suffix-test || fail "local preset changed routing before group copy"
apply_snapshot <"$ACTIVATION_TMP/group.json" || fail "imported group apply"
if resource_http suffix-test; then fail "imported TLD suffix did not block the apex"; fi
if resource_http child.suffix-test; then fail "imported TLD suffix did not block a subdomain"; fi
resource_http child.suffix-test.invalid || fail "imported TLD suffix matched a non-suffix"
resource_http notsuffix-test || fail "imported TLD suffix matched without a label boundary"
resource_http resource-off.test || fail "imported disabled entry was activated"
apply_snapshot <"$ACTIVATION_TMP/baseline.json" || fail "resource scenario restore"
resource_http child.suffix-test || fail "clearing imported group did not restore routing"
ok "resource preview is read-only; local preset is inert; applied group honors suffix and disabled entry"

activation_apply() {
	python3 - "$ACTIVATION_TMP/baseline.json" "$1" >"$ACTIVATION_TMP/draft.json" <<'PY'
import json,sys
c=json.load(open(sys.argv[1]))
mode=sys.argv[2]
for cn in c["connections"]:
    cn["disabled"] = cn["id"] == "main" or mode in ("blocked", "client-blocked", "direct")
    if mode == "intermediate" and cn["id"] == "vless":
        cn["disabled"], cn["fallback"] = True, "ss"
    if mode == "direct" and cn["id"] == "main":
        cn["fallback"] = "direct"
if mode in ("blocked", "direct"):
    c["networks"][0]["mode"], c["networks"][0]["target"] = "full", "main"
if mode == "client-blocked":
    c["clients"] = [{"name":"Activation client","mac":"02:00:00:00:00:77","ip":"192.168.77.10","mode":"full","target":"main"}]
print(json.dumps(c))
PY
	apply_snapshot <"$ACTIVATION_TMP/draft.json" || fail "activation $1 apply"
}
activation_rule_apply() {
	python3 - "$ACTIVATION_TMP/baseline.json" "$1" >"$ACTIVATION_TMP/draft.json" <<'PY'
import json,sys
c=json.load(open(sys.argv[1]))
mode=sys.argv[2]
g={"name":"Activation rules","target":"block","entries":["ads.test","198.51.100.3/32"]}
if mode == "entries-off":
    g["disabled_entries"]=["ADS.TEST","198.51.100.3/32"]
elif mode in ("parent-off","parent-on"):
    g["disabled"]=mode == "parent-off"
    g["disabled_entries"]=["ADS.TEST"]
elif mode == "geo-off":
    g={"name":"Empty inverted geo","target":"block","countries":[" ru "],
       "disabled_countries":["rU"],"except":True}
c["groups"]=[g]
c["clients"]=[]
c["networks"][0]["mode"]="split"
c["networks"][0].pop("target",None)
print(json.dumps(c))
PY
	apply_snapshot "$1" <"$ACTIVATION_TMP/draft.json" || fail "rule activation $1 apply"
}
activation_ads_allowed() {
	answer=$(ip netns exec client dig +short +time=2 +tries=1 @8.8.8.8 x.ads.test A)
	[ "$answer" = "198.51.100.2" ] || fail "disabled block domain still affects DNS: $answer"
}
activation_apply reserve
route_is vless "group «With fallback»"
activation_apply intermediate
route_is ss "group «With fallback»"
for activation_mode in blocked client-blocked; do
	activation_apply "$activation_mode"
	if ip netns exec client curl -fsS -m 3 -H 'Host: backup.test' http://198.51.100.3/ >/dev/null 2>&1; then
		fail "all-disabled $activation_mode selection escaped directly"
	fi
	api_get status | python3 -c 'import json,sys;s=json.load(sys.stdin);assert s["failover"]["main"]["active"]=="block";assert all(not h["ok"] and h.get("error")=="connection is disabled" for h in s["health"].values())' || fail "disabled status or stale selection"
done
activation_apply direct
ip netns exec client curl -fsS -m 3 -H 'Host: backup.test' http://198.51.100.3/ >/dev/null || fail "explicit direct fallback"
apply_snapshot <"$ACTIVATION_TMP/baseline.json" || fail "activation restore"
route_is main "group «With fallback»"
activation_rule_apply rules-on
if ip netns exec client curl -fsS -m 3 http://198.51.100.3/ >/dev/null 2>&1; then
	fail "active IP block did not reject traffic"
fi
answer=$(ip netns exec client dig +short +time=2 +tries=1 @8.8.8.8 x.ads.test A)
[ "$answer" = "0.0.0.0" ] || fail "active domain block did not affect DNS"
activation_rule_apply entries-off
ip netns exec client curl -fsS -m 3 http://198.51.100.3/ >/dev/null || fail "disabled IP block remained active"
activation_ads_allowed
api_get config | python3 -c 'import json,sys;g=json.load(sys.stdin)["groups"][0];assert len(g["entries"])==2 and len(g["disabled_entries"])==2' || fail "off state deleted original rules"
activation_rule_apply parent-off
ip netns exec client curl -fsS -m 3 http://198.51.100.3/ >/dev/null || fail "disabled group remained active"
activation_ads_allowed
activation_rule_apply parent-on
if ip netns exec client curl -fsS -m 3 http://198.51.100.3/ >/dev/null 2>&1; then
	fail "re-enabled parent did not restore its active child"
fi
activation_ads_allowed
activation_rule_apply geo-off
ip netns exec client curl -fsS -m 3 http://198.51.100.3/ >/dev/null || fail "all-off inverted geo became a global block"
apply_snapshot <"$ACTIVATION_TMP/baseline.json" || fail "rule activation restore"
route_is main "group «With fallback»"
ok "activation rules: off domain/IP and group release DNS/traffic; parent preserves child state; all-off country inversion stays inactive"

# --- Native SRS uses the same Apply and Previous flow as the panel.
native_srs_http() { # phase, host, expected WAN peer
	uri="/?native-srs=$1-$2"
	ip netns exec client curl -fsS -m 3 --noproxy '*' -H "Host: $2" "http://198.51.100.3$uri" >/dev/null ||
		fail "SRS $1: $2 is unavailable"
	got=$(awk -v uri="$uri" '$7 == uri { print $1; exit }' /tmp/http.log)
	[ "$got" = "$3" ] || fail "SRS $1: $2 reached WAN from '$got', want $3"
}
srs_match=job42.native-srs.test
srs_manual=job17.native-srs.test
srs_other=jobx.native-srs.test
native_srs_http baseline "$srs_match" 198.51.100.1
native_stage=$(
	python3 - <<'PY' | curl -fsS -m 10 -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/octet-stream' \
		--data-binary @- http://127.0.0.1:8086/api/native-rule-sets/stage
import sys, zlib

# Pinned sing-box common/srs/binary.go: one default rule, one domain_regex
# item (4), a short length-prefixed pattern, then final (255), not inverted.
pattern = rb"^job[0-9]+\.native-srs\.test$"
sys.stdout.buffer.write(b"SRS\x01" + zlib.compress(bytes([1, 0, 4, 1, len(pattern)]) + pattern + b"\xff\x00"))
PY
) || fail "stage native SRS"
native_srs_http staged "$srs_match" 198.51.100.1
python3 - "$ACTIVATION_TMP/baseline.json" "$native_stage" "$srs_manual" >"$ACTIVATION_TMP/native.json" <<'PY'
import json, sys

with open(sys.argv[1]) as f:
    config = json.load(f)
config["native_rule_sets"] = [{
    "id": "test-regex", "name": "Native fixture", "digest": json.loads(sys.argv[2])["digest"],
    "url": "https://example.test/fixture.srs",
}]
config["groups"][:0] = [
    {"name": "SRS fixture", "target": "ss", "native_rule_sets": ["test-regex"]},
    {"name": "Manual SRS override", "target": "direct", "entries": [sys.argv[3]]},
]
print(json.dumps(config))
PY
apply_snapshot <"$ACTIVATION_TMP/native.json" || fail "native SRS Apply"
native_srs_http applied "$srs_match" 198.51.100.2
native_srs_http applied "$srs_other" 198.51.100.1
native_srs_http applied "$srs_manual" 198.51.100.1
api_get 'journal/routes?limit=20' | python3 -c '
import json, sys
entries = json.load(sys.stdin)["entries"]
for host, outbound, group in (
    (sys.argv[1], "ss", "native SRS: group \u00abSRS fixture\u00bb"),
    (sys.argv[2], "direct", "group \u00abManual SRS override\u00bb"),
):
    entry = next((e for e in entries if e["host"] == host), None)
    assert entry and entry["outbound"] == outbound and entry["rule"].endswith(group), entry
' "$srs_match" "$srs_manual" || fail "native SRS routing journal"
ok "staged SRS is inert; Apply routes only the regex match through Shadowsocks; the later manual entry wins"

# Lose all derived rules as on reboot with volatile OpenWrt /var, and
# allow only fixture IPv4 egress. The durable SRS bytes must still load.
kill -TERM "$KPID"
wait "$KPID"
[ -s /tmp/journal/routes.jsonl ] && [ -s /tmp/journal/audit.jsonl ] || { ls -la /tmp/journal; fail "journals were not flushed to disk on shutdown"; }
grep -q 'Stop keenProxy' /tmp/journal/audit.jsonl || { cat /tmp/journal/audit.jsonl; fail "shutdown event was not flushed to audit journal"; }
ok "graceful shutdown flushed route and audit journals to disk"
rm -rf /tmp/rule-sets
iptables -N NATIVE_SRS_OFFLINE
iptables -A NATIVE_SRS_OFFLINE -o lo -j RETURN
iptables -A NATIVE_SRS_OFFLINE -d 192.168.77.0/24 -j RETURN
iptables -A NATIVE_SRS_OFFLINE -d 198.51.100.0/24 -j RETURN
iptables -A NATIVE_SRS_OFFLINE -j REJECT
iptables -I OUTPUT -j NATIVE_SRS_OFFLINE
start_main
waitfor '/api/status' '"firewall":true' 10 || fail "restart with applied native SRS"
native_srs_http restarted "$srs_match" 198.51.100.2
srs_digest=$(printf '%s\n' "$native_stage" | python3 -c 'import json,sys; print(json.load(sys.stdin)["digest"])')
api_get native-rule-sets | python3 -c '
import json, sys
status, = json.load(sys.stdin)
assert not status.get("recovery_required") and status["active_digest"] == sys.argv[1] and status["active_at"] > 0, status
' "$srs_digest" || fail "healthy SRS restart reported unavailable"

# A missing applied file keeps management up without claiming a live plan.
kill -TERM "$KPID"
wait "$KPID"
mv "/tmp/config.yaml.native-srs/$srs_digest.srs" "$ACTIVATION_TMP/native-backup.srs"
start_main
waitfor '/api/native-rule-sets' '"recovery_required":true' 10 || fail "report missing native SRS at startup"
api_get native-rule-sets | python3 -c '
import json, sys
status, = json.load(sys.stdin)
assert status["recovery_required"] and not status.get("active_digest"), status
' || fail "missing native SRS was reported active"
waitfor '/api/status' '"firewall":false' 10 || fail "management-only startup with missing SRS"
api_get config >"$ACTIVATION_TMP/native-recovery.json"
refresh_status=$(curl -sS -m 5 -X POST -H "Authorization: Bearer $TOKEN" \
	-o /dev/null -w '%{http_code}' http://127.0.0.1:8086/api/native-rule-sets/test-regex/refresh) || fail "read SRS refresh response"
[ "$refresh_status" = "409" ] || fail "native SRS refresh must reject recovery state, got HTTP $refresh_status"
api_get config | cmp -s "$ACTIVATION_TMP/native-recovery.json" - || fail "refresh changed recovery configuration"
restaged=$(curl -fsS -m 10 -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/octet-stream' \
	--data-binary @"$ACTIVATION_TMP/native-backup.srs" http://127.0.0.1:8086/api/native-rule-sets/stage) || fail "stage exact SRS backup"
[ "$restaged" = "$native_stage" ] || fail "restore digest changed"
waitfor '/api/status' '"firewall":false' 2 || fail "SRS restore must wait for Apply"
api_get config | apply_snapshot || fail "reapply saved policy after restoring SRS"
waitfor '/api/status' '"firewall":true' 10 || fail "reapply restored SRS with management reachable"
api_get native-rule-sets | python3 -c '
import json, sys
status, = json.load(sys.stdin)
assert not status.get("recovery_required") and status["active_digest"] == sys.argv[1], status
' "$srs_digest" || fail "SRS recovery did not clear"
native_srs_http recovered "$srs_match" 198.51.100.2
ok "missing SRS at startup keeps management available; exact file restore and ordinary Apply recover routing"
iptables -D OUTPUT -j NATIVE_SRS_OFFLINE
iptables -F NATIVE_SRS_OFFLINE
iptables -X NATIVE_SRS_OFFLINE

apply_snapshot <"$ACTIVATION_TMP/baseline.json" || fail "remove native SRS"
native_srs_http removed "$srs_match" 198.51.100.1
api_get config/previous >"$ACTIVATION_TMP/native-previous.json"
native_srs_http previous-preview "$srs_match" 198.51.100.1
apply_snapshot <"$ACTIVATION_TMP/native-previous.json" || fail "restore Previous with native SRS"
native_srs_http previous-applied "$srs_match" 198.51.100.2
native_srs_http previous-applied "$srs_other" 198.51.100.1
apply_snapshot <"$ACTIVATION_TMP/baseline.json" || fail "restore baseline after native SRS"
native_srs_http restored "$srs_match" 198.51.100.1
native_srs_http restored "$srs_other" 198.51.100.1
ok "native SRS survives restart and Previous Apply without re-upload; removing it restores baseline routing"

# --- Optional plaintext DNS fallback after tunnel and direct DoT fail.
udp_fallback_draft() {
	python3 - "$ACTIVATION_TMP/baseline.json" "$1" <<'PY'
import json, sys

with open(sys.argv[1]) as f:
    config = json.load(f)
# Keep the local block, but remove routing groups that cause DNS prefetch.
config["groups"] = [g for g in config["groups"] if g["target"] == "block"]
dns = config["dns"]
# The existing WAN resolver also listens on 53; sharing its port is allowed.
dns.update(listen="0.0.0.0:53", route="connection", connection="vless", failure="direct",
           upstreams=["tls://198.51.100.3:8853"])
dns.pop("udp_fallback", None)
if sys.argv[2]:
    dns["udp_fallback"] = sys.argv[2]
print(json.dumps(config))
PY
}
udp_fallback_seen() ( # name, cumulative WAN datagrams, resolver queries
	packets=$(ip netns exec wan iptables -w -t mangle -n -v -x -L PREROUTING |
		awk '$3 == "DNS_UDP_FALLBACK_SEEN" {print $1}')
	[ "$packets" = "$2" ] || fail "DNS UDP fallback $1: expected $2 cumulative WAN datagrams, got '$packets'"
	awk -v start="$udp_fallback_log_start" -v name="$1" -v want="$3" '
		NR > start && NF >= 4 && $(NF-3) == "query[A]" && $(NF-2) == name {
			seen++
			if ($NF != "198.51.100.1") wrong_peer = 1
		}
		END {exit (wrong_peer || seen != want)}
	' /tmp/dnsmasq.log || fail "DNS UDP fallback $1: expected $3 WAN resolver queries from the router"
)
udp_fallback_query() ( # name, status, answer, cumulative WAN datagrams, resolver queries
	reply=$(ip netns exec client dig -b 192.168.77.10 +notcp +ignore +noedns \
		+noall +comments +answer +time=12 +tries=1 @198.51.100.3 "$1" A) || fail "DNS UDP fallback query $1"
	printf '%s\n' "$reply" | grep -Fq "status: $2," || fail "DNS UDP fallback $1: expected $2, got $reply"
	answer=$(printf '%s\n' "$reply" | awk '$4 == "A" {print $5}')
	[ "$answer" = "$3" ] || fail "DNS UDP fallback $1: expected answer '$3', got '$answer'"
	udp_fallback_seen "$1" "$4" "$5"
)

# TCP 8853 is closed in WAN. Observe actual arriving UDP datagrams on eth0,
# separately from dnsmasq's query/peer log (which also sees locally relayed queries).
udp_fallback_draft '' >"$ACTIVATION_TMP/dns-udp-off.json"
udp_fallback_draft '198.51.100.3:53' >"$ACTIVATION_TMP/dns-udp-on.json"
apply_snapshot <"$ACTIVATION_TMP/dns-udp-off.json" || fail "apply encrypted DNS without UDP fallback"
udp_fallback_log_start=$(wc -l </tmp/dnsmasq.log)
ip netns exec wan iptables -w -t mangle -N DNS_UDP_FALLBACK_SEEN
ip netns exec wan iptables -w -t mangle -A PREROUTING -i eth0 -d 198.51.100.3 -p udp --dport 53 -j DNS_UDP_FALLBACK_SEEN
udp_fallback_query udp-fallback-before.example.test SERVFAIL '' 0 0
api_post dns/check "$(cat "$ACTIVATION_TMP/dns-udp-on.json")" | python3 -c '
import json, sys
probe = json.load(sys.stdin)
assert probe["rcode"] == 0 and probe["route"] == "udp-fallback", probe
' || fail "DNS check through draft UDP fallback"
udp_fallback_seen example.com 1 1
udp_fallback_query udp-fallback-unapplied.example.test SERVFAIL '' 1 0
apply_snapshot <"$ACTIVATION_TMP/dns-udp-on.json" || fail "enable UDP DNS fallback through Apply"
udp_fallback_query udp-fallback-enabled.example.test NOERROR 198.51.100.2 2 1
udp_fallback_query udp-fallback-blocked.ads.test NOERROR 0.0.0.0 2 0
apply_snapshot <"$ACTIVATION_TMP/dns-udp-off.json" || fail "disable UDP DNS fallback through Apply"
udp_fallback_query udp-fallback-after.example.test SERVFAIL '' 2 0

# Add a kernel local route after Apply, without assigning an interface address.
# Count and reject any attempted self-send before it can recurse into the listener.
udp_fallback_draft '203.0.113.77:53' >"$ACTIVATION_TMP/dns-udp-self.json"
iptables -w -I OUTPUT -d 203.0.113.77 -p udp --dport 53 -m comment --comment DNS_UDP_FALLBACK_SELF -j REJECT
apply_snapshot <"$ACTIVATION_TMP/dns-udp-self.json" || fail "apply UDP DNS fallback before local route exists"
ip route add local 203.0.113.77/32 dev lo
udp_fallback_query udp-fallback-self.example.test SERVFAIL '' 2 0
self_packets=$(iptables -w -n -v -x -L OUTPUT | awk '$3 == "REJECT" && /DNS_UDP_FALLBACK_SELF/ {print $1}')
[ "$self_packets" = 0 ] || fail "DNS UDP fallback attempted self-delivery ($self_packets datagrams)"
ip route del local 203.0.113.77/32 dev lo
iptables -w -D OUTPUT -d 203.0.113.77 -p udp --dport 53 -m comment --comment DNS_UDP_FALLBACK_SELF -j REJECT

ip netns exec wan iptables -w -t mangle -D PREROUTING -i eth0 -d 198.51.100.3 -p udp --dport 53 -j DNS_UDP_FALLBACK_SEEN
ip netns exec wan iptables -w -t mangle -X DNS_UDP_FALLBACK_SEEN
apply_snapshot <"$ACTIVATION_TMP/baseline.json" || fail "restore configuration after UDP DNS fallback"
ok "DNS UDP fallback: only the explicit draft probe and the enabled client query reached WAN, one datagram each"
ok "DNS UDP fallback: remote listener-numbered port works, kernel local route sends no self datagrams"

activation_cleanup
ACTIVATION_TMP=""
trap - 0 1 2 15
ok "activation: disabled primary and intermediate bypassed; all-off network/client references block; explicit direct and re-enable restore"

# --- Multiple ingress interfaces, with source-CIDR eligibility on all three links.
# The two extra clients have WAN return routes, so successful direct traffic
# (not a timeout) is the negative control for unselected and removed ingress.
for net in 78 79; do
	ip netns add "client$net"
	iface="lan$net"
	if [ "$net" = 79 ]; then
		iface=br2
		ip link add br2 type bridge
		ip link add veth-79 type veth peer name eth0 netns client79
		ip link set veth-79 master br2 up
	else
		ip link add "$iface" type veth peer name eth0 netns "client$net"
	fi
	ip addr add "192.168.$net.1/24" dev "$iface"
	ip link set "$iface" up
	ip -n "client$net" addr add "192.168.$net.10/24" dev eth0
	ip -n "client$net" link set eth0 up
	ip -n "client$net" link set lo up
	ip -n "client$net" route add default via "192.168.$net.1"
	ip -n wan route add "192.168.$net.0/24" via 198.51.100.1
done
ip -n client78 addr add 192.168.78.11/24 dev eth0 # DNS bypass source on additional ingress
# Neither protected destination is private or covered by a source policy.
ip addr add 192.0.2.1/24 dev br0
ip -n client addr add 192.0.2.10/24 dev eth0
ip addr add 198.18.79.1/24 dev br2
ip -n client79 addr add 198.18.79.10/24 dev eth0
# A more-specific WAN route overlaps the primary LAN aggregate.
ip route add 192.0.2.128/25 dev veth-w src 198.51.100.1
ip -n wan addr add 192.0.2.130/32 dev eth0
ip netns exec wan python3 -u - <<'PY' >/tmp/multi-lan-udp.log 2>&1 &
import select, socket

sockets = []
for host, ports in (("198.51.100.3", (3978,)),
                     ("198.51.100.4", (80, 3977, 3978, 3980, 3981)),
                     ("198.51.100.5", (3978,)),
                     ("198.51.100.7", (3978,)),
                     ("198.51.100.8", (3978,))):
    for port in ports:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((host, port))
        sockets.append(s)
print("ready")
while True:
    readable, _, _ = select.select(sockets, [], [])
    for s in readable:
        data, peer = s.recvfrom(1024)
        reply = data + b" " + peer[0].encode()
        if data.startswith(b"direct-source-mixed-"):
            host, port = s.getsockname()
            reply += f" {host}:{port}".encode()
        s.sendto(reply, peer)
PY
UDP_PID=$!
for i in $(seq 1 20); do
	grep -qx ready /tmp/multi-lan-udp.log && break
	sleep 0.1
done
grep -qx ready /tmp/multi-lan-udp.log || { cat /tmp/multi-lan-udp.log; fail "UDP echo server"; }

multi_lan_apply() {
	apply_snapshot || { tail -30 /tmp/keenproxy.log; fail "$1 Apply"; }
}
api_get config >/tmp/multi-lan-baseline.json
python3 -c '
import json, sys
c = json.load(sys.stdin)
c["lan"]["additional_interfaces"] = ["lan78"]
c["lan"]["wan"] = "veth-w"
c["intercept"]["mode"] = "tproxy"
c["networks"][0]["cidr"] = "192.168.0.0/16"
c["dns"]["bypass_sources"] = ["192.168.77.11", "192.168.78.11"]
print(json.dumps(c))
' </tmp/multi-lan-baseline.json | multi_lan_apply 'enable multiple ingress'

# Unlike HTTPServer, TCPServer starts without a reverse-DNS lookup of its bind address.
lan_http='import http.server, socketserver, sys
with socketserver.TCPServer((sys.argv[1], 80), http.server.SimpleHTTPRequestHandler) as server:
    server.serve_forever()'

wait_lan_http() {
	for i in $(seq 1 20); do
		curl -fsS -m 1 --noproxy '*' "http://$1/" >/dev/null 2>&1 && return 0
		sleep 0.1
	done
	return 1
}

# A live service would be reachable via REDIRECT if it never entered FORWARD.
check_inter_lan_deny() ( # namespace, router output interface, host, destination range
	ns=$1 iface=$2 host=$3 prefix=$4
	ip netns exec "$ns" python3 -u -c "$lan_http" "$host" >"/tmp/inter-lan-$iface.log" 2>&1 &
	pid=$!
	wait_lan_http "$host" || { cat "/tmp/inter-lan-$iface.log"; fail "LAN service $host must be reachable from the router"; }
	iptables -w -N DENY_INTERLAN
	# Append after the KeenProxy FORWARD jump: a QUIC rejection must not hide this rule.
	iptables -w -A FORWARD -i lan78 -o "$iface" -d "$prefix" -j DENY_INTERLAN
	iptables -w -A DENY_INTERLAN -p tcp --dport 80 -j REJECT --reject-with tcp-reset
	iptables -w -A DENY_INTERLAN -p udp --dport 3978 -j DROP
	iptables -w -A DENY_INTERLAN -p udp --dport 443 -j DROP
	if ip netns exec client78 curl -fsS -m 3 --noproxy '*' --interface 192.168.78.10 -H 'Host: steam.test' "http://$host/" >/dev/null 2>&1; then
		fail "additional ingress bypassed the $iface FORWARD deny via REDIRECT"
	fi
	ip netns exec client78 python3 - "$host" <<'PY'
import socket, sys

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.bind(("192.168.78.10", 0))
    for port in (3978, 443):
        s.sendto(b"inter-lan", (sys.argv[1], port))
PY
	inter_lan_denied() {
		iptables -w -n -v -x -L DENY_INTERLAN | awk '
			$3 == "REJECT" || $3 == "DROP" {rules++; if ($1 > 0) hits++}
			END {exit !(rules == 3 && hits == 3)}
		'
	}
	for i in $(seq 1 20); do
		inter_lan_denied && break
		sleep 0.1
	done
	inter_lan_denied || { iptables -w -n -v -x -L DENY_INTERLAN; fail "TCP, UDP, and UDP/443 must hit the $iface FORWARD deny"; }
	iptables -w -D FORWARD -i lan78 -o "$iface" -d "$prefix" -j DENY_INTERLAN
	iptables -w -F DENY_INTERLAN
	iptables -w -X DENY_INTERLAN
	kill "$pid"
	wait "$pid" || true
	ok "TCP, UDP, and QUIC from additional ingress respect the router's $iface forwarding deny"
)
check_inter_lan_deny client br0 192.0.2.10 192.0.2.0/24
check_inter_lan_deny client79 br2 198.18.79.10 198.18.79.0/24

ip netns exec wan python3 -u -c "$lan_http" 192.0.2.130 >/tmp/wan-carve-out.log 2>&1 &
WAN_CARVE_PID=$!
wait_lan_http 192.0.2.130 || { cat /tmp/wan-carve-out.log; fail "overlapping WAN host must be reachable from the router"; }
ip netns exec client78 curl -fsS -m 3 --noproxy '*' --interface 192.168.78.10 -H 'Host: steam.test' \
	'http://192.0.2.130/?wan-carve-out' >/dev/null || fail "connected WAN HTTP"
awk '$1 == "198.51.100.1" && $7 == "/?wan-carve-out" {found=1} END {exit !found}' /tmp/wan-carve-out.log ||
	fail "more-specific WAN destination bypassed the proxy"
kill "$WAN_CARVE_PID"
wait "$WAN_CARVE_PID" || true
ip -n wan addr del 192.0.2.130/32 dev eth0
ip route del 192.0.2.128/25 dev veth-w
ip -n client addr del 192.0.2.10/24 dev eth0
ip addr del 192.0.2.1/24 dev br0
ip -n client79 addr del 198.18.79.10/24 dev eth0
ip addr del 198.18.79.1/24 dev br2
ok "an overlapping, more-specific connected WAN route still uses the proxy"

# A bare main-table route (no matching interface address) can appear
# after Apply, as with an unnumbered tunnel. Removal must retire its bypass too.
wait_protected_route() { # prefix, expected number of application bypass rules
	for i in $(seq 1 25); do
		rules=$(iptables-save) || return 1
		exact=$(printf '%s\n' "$rules" | awk -v dst="$1" '
			$1 == "-A" && $2 ~ /^KEENPROXY_(TCP|UDP|QUIC)$/ && $3 == "-d" && $4 == dst && $6 == "RETURN" {count++}
			END {print count+0}
		')
		[ "$exact" = "$2" ] && return 0
		sleep 0.2
	done
	return 1
}
ip route add 203.0.113.128/25 dev lan78
wait_protected_route 203.0.113.128/25 3 || fail "watchdog did not bypass a newly attached prefix on additional ingress"

# A failed Apply aimed at another ingress must not replace the live bypass.
api_get config | python3 -c '
import json, sys
c = json.load(sys.stdin)
c["lan"]["additional_interfaces"] = ["br2"]
c["dns"]["listen"] = "0.0.0.0:8086"  # the panel already occupies this TCP listener
print(json.dumps(c))
' | curl -sS -m 15 -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
	--data-binary @- http://127.0.0.1:8086/api/config >/tmp/inter-lan-rollback.json || fail "failed Apply request"
grep -q 'DNS: .*address already in use' /tmp/inter-lan-rollback.json || { cat /tmp/inter-lan-rollback.json; fail "expected DNS bind failure"; }
api_get config | python3 -c 'import json,sys; assert json.load(sys.stdin)["lan"]["additional_interfaces"] == ["lan78"]' || fail "Apply did not roll back ingress"
wait_protected_route 203.0.113.128/25 3 || fail "rollback lost the protected prefix on the previous ingress"
ip route del 203.0.113.128/25 dev lan78
wait_protected_route 203.0.113.128/25 0 || fail "watchdog kept bypassing a removed prefix"
ok "watchdog protects and retires bare directly connected routes on additional ingress"

probe_lan() ( # namespace, client IPv4, expected DNS answer, expected WAN peer, fresh source port base
	for transport in +notcp +tcp; do
		name="$5-${transport#+}.ads.test"
		answer=$(ip netns exec "$1" dig "$transport" -b "$2#$5" +short +time=2 +tries=1 \
			@198.51.100.3 "$name" A) || fail "DNS $transport from $2 (probe $5)"
		[ "$answer" = "$3" ] || fail "DNS $transport from $2 (probe $5): '$answer', want '$3'"
		if [ "$3" = 198.51.100.2 ]; then
			grep -Fq "query[A] $name from $2" /tmp/dnsmasq.log ||
				fail "DNS $transport did not reach WAN from $2 (probe $5)"
		fi
	done
	ip netns exec "$1" curl -fsS -m 3 --noproxy '*' --interface "$2" --local-port "$(($5 + 1))" \
		"http://198.51.100.3/?multi-lan=$5" >/dev/null || fail "HTTP from $2 (probe $5)"
	awk -v peer="$4" -v uri="/?multi-lan=$5" '$1 == peer && $7 == uri { found=1 } END { exit !found }' \
		/tmp/http.log || fail "HTTP from $2 did not reach WAN as $4 (probe $5)"
	ip netns exec "$1" python3 - "$2" "$4" "$5" <<'PY' || fail "UDP from $2 did not reach WAN as $4 (probe $5)"
import socket, sys

source, peer, probe = sys.argv[1:]
payload = ("multi-lan-" + probe).encode()
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.bind((source, int(probe) + 2))
    s.settimeout(2)
    s.connect(("198.51.100.3", 3978))
    s.sendall(payload)
    reply = s.recv(1024)
    assert reply == payload + b" " + peer.encode(), reply
PY
)
probe_lan client   192.168.77.10 0.0.0.0      198.51.100.1 22300
probe_lan client78 192.168.78.10 0.0.0.0      198.51.100.1 22310
probe_lan client78 192.168.78.11 198.51.100.2 198.51.100.1 22320
probe_lan client79 192.168.79.10 198.51.100.2 192.168.79.10 22330
ok "both selected ingress interfaces intercept DNS, TCP, and UDP TPROXY; DNS bypass and unselected ingress stay direct"

# Firmware marks its own cloud sockets with 0x0ffffaaa, which contains the TPROXY
# bit 0x2000. Without a vendor policy rule for that mark, only the ingress scope
# keeps router-originated connections out of the local TPROXY table (#315).
tproxy_rules=$(ip -4 rule show priority 10100)
for iface in br0 lan78; do
	printf '%s\n' "$tproxy_rules" | grep -Eq " iif $iface( |\$)" || fail "no TPROXY policy rule for $iface: $tproxy_rules"
done
if printf '%s\n' "$tproxy_rules" | grep -vq ' iif '; then
	fail "unscoped TPROXY policy rule: $tproxy_rules"
fi
marked_route=$(ip -4 route get 198.51.100.3 mark 0x0ffffaaa)
printf '%s\n' "$marked_route" | grep -q '^198\.51\.100\.3 .*dev veth-w' ||
	fail "router-originated marked traffic does not use WAN: $marked_route"
python3 - <<'PY' || fail "router-originated TCP connection with the firmware mark"
import socket

with socket.socket() as s:
    s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, 0x0ffffaaa)
    s.settimeout(3)
    s.connect(("198.51.100.3", 80))
    s.sendall(b"GET /?firmware-mark HTTP/1.0\r\n\r\n")
    reply = s.recv(64)
    assert b" 200 " in reply, reply
PY
grep -q '"GET /?firmware-mark ' /tmp/http.log || fail "firmware-marked connection did not reach WAN"
ok "TPROXY policy rules are scoped to LAN ingress; firmware-marked router traffic reaches WAN"

wait_ingress() { # interface, "present" or "absent"
	for i in $(seq 1 30); do
		if iptables-save | grep -q " -i $1 "; then
			[ "$2" = present ] && return 0
		else
			[ "$2" = absent ] && return 0
		fi
		sleep 0.2
	done
	return 1
}
. /work/test/netns/wan-exclusions.sh

# Remove only the interface, keeping the eligible CIDR and TPROXY active.
api_get config | python3 -c 'import json,sys; c=json.load(sys.stdin); del c["lan"]["additional_interfaces"]; print(json.dumps(c))' |
	multi_lan_apply 'remove additional ingress'
probe_lan client78 192.168.78.10 198.51.100.2 192.168.78.10 22340
probe_lan client   192.168.77.10 0.0.0.0      198.51.100.1 22350

# Exercise the compiled group format with a synthetic media /32. The catalog
# preview is covered separately by the API test. Neither address uses DNS.
api_get config | python3 -c '
import json, sys
c = json.load(sys.stdin)
c["groups"] = [{"name": "Media", "target": "ss", "entries": ["198.51.100.3/32"]}]
print(json.dumps(c))
' | multi_lan_apply 'apply exact media prefix'
ip netns exec client python3 - <<'PY' || fail "exact UDP media prefix did not select only the tunnel destination"
import socket

for dst, peer in (("198.51.100.3", "198.51.100.2"), ("198.51.100.4", "198.51.100.1")):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(3)
        s.connect((dst, 3978))
        s.sendall(b"media-prefix")
        reply = s.recv(1024)
        assert reply == b"media-prefix " + peer.encode(), (dst, reply)
PY
ok "TPROXY sends raw UDP for exactly the selected /32 through the tunnel without DNS"

# The WAN echo returns the observed source: tunnel server (.2), router
# direct (.1), or the original LAN source when interception is bypassed.
api_get config | python3 -c '
import json, sys
c = json.load(sys.stdin)
c["lan"]["additional_interfaces"] = ["lan78"]
c["groups"] = [
    {"name": "Earlier IP", "target": "direct", "entries": ["198.51.100.3/32"]},
    {"name": "Ordinary UDP", "target": "ss", "udp_ports": ["80", "3978-3980"]},
    {"name": "Later IP", "target": "direct", "entries": ["198.51.100.5/32"]},
]
c["clients"] = [
    {"name": "Off client", "mac": "02:00:00:00:77:11", "ip": "192.168.77.11", "mode": "off"},
    {"name": "Full direct client", "mac": "02:00:00:00:78:10", "ip": "192.168.78.10", "mode": "full", "target": "direct"},
    {"name": "Split client", "mac": "02:00:00:00:78:11", "ip": "192.168.78.11", "mode": "split"},
]
print(json.dumps(c))
' | multi_lan_apply 'apply wildcard UDP ports'

probe_udp_ports() ( # namespace, source IPv4, then destination:port:expected WAN peer
	ns=$1 source=$2
	shift 2
	ip netns exec "$ns" python3 - "$source" "$@" <<'PY' || fail "UDP port routing from $source"
import socket, sys

source, *probes = sys.argv[1:]
for probe in probes:
    host, port, peer = probe.split(":")
    payload = b"ordinary UDP port probe"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind((source, 0))
        s.settimeout(3)
        s.connect((host, int(port)))
        s.sendall(payload)
        reply = s.recv(1024)
        assert reply == payload + b" " + peer.encode(), (probe, reply)
PY
)
probe_udp_ports client 192.168.77.10 \
	198.51.100.4:80:198.51.100.2 \
	198.51.100.4:3977:198.51.100.1 198.51.100.4:3978:198.51.100.2 \
	198.51.100.4:3980:198.51.100.2 198.51.100.4:3981:198.51.100.1 \
	198.51.100.3:3978:198.51.100.1 198.51.100.5:3978:198.51.100.2
probe_udp_ports client 192.168.77.11 198.51.100.4:80:192.168.77.11
probe_udp_ports client78 192.168.78.10 198.51.100.4:80:198.51.100.1
probe_udp_ports client78 192.168.78.11 198.51.100.4:80:198.51.100.2
probe_udp_ports client79 192.168.79.10 198.51.100.4:80:192.168.79.10
ip netns exec client curl -fsS -m 3 --noproxy '*' 'http://198.51.100.4/?udp-port-tcp-control' >/dev/null ||
	fail "TCP on a selected UDP port failed"
awk '$1 == "198.51.100.1" && $7 == "/?udp-port-tcp-control" {found=1} END {exit !found}' /tmp/steam.log ||
	fail "TCP on a selected UDP port did not stay direct"
ok "wildcard UDP ports match ordinary datagrams and inclusive ranges in split mode, honor group order, and leave TCP, full, off and unselected ingress alone"

# Compare peers on fresh TCP and UDP flows; the fixture has no WAN SNAT.
probe_direct_source() ( # namespace, client IP, destination, HTTP log, expected peer or reject, source port
	request="/?direct-source=$6"
	if ip netns exec "$1" curl -fsS -m 2 --noproxy '*' --interface "$2" --local-port "$6" \
		"http://$3$request" >/dev/null 2>&1; then
		[ "$5" != reject ] || fail "TCP $2 -> $3 unexpectedly succeeded"
		awk -v peer="$5" -v uri="$request" '
			$1 == peer && $7 == uri {found=1} END {exit !found}
		' "$4" || fail "TCP $2 -> $3 did not reach WAN as $5"
	else
		[ "$5" = reject ] || fail "TCP $2 -> $3 failed (expected WAN peer $5)"
	fi
	ip netns exec "$1" python3 - "$2" "$3" "$5" "$6" <<'PY' || fail "UDP $2 -> $3 (expected $5)"
import socket, sys

source, host, peer, port = sys.argv[1:]
payload = ("direct-source-" + port).encode()
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.bind((source, int(port)))
    s.settimeout(2)
    s.connect((host, 3978))
    try:
        s.sendall(payload)
        reply = s.recv(1024)
    except (TimeoutError, ConnectionRefusedError):
        if peer != "reject":
            raise
    else:
        assert peer != "reject" and reply == payload + b" " + peer.encode(), reply
PY
)

# Count all arrivals, not just replies: a fallback might emit a SYN or a
# datagram that never gets a response back to the intercepted client.
expect_no_direct_source_delivery() ( # blocked destination, probe command and arguments
	blocked_dst=$1
	shift
	ip netns exec wan iptables -w -N DIRECT_SOURCE_SEEN
	ip netns exec wan iptables -w -A DIRECT_SOURCE_SEEN -p tcp --dport 80
	ip netns exec wan iptables -w -A DIRECT_SOURCE_SEEN -p udp --dport 3978
	ip netns exec wan iptables -w -I INPUT -d "$blocked_dst" -j DIRECT_SOURCE_SEEN
	"$@"
	counters=$(ip netns exec wan iptables -w -n -v -x -L DIRECT_SOURCE_SEEN)
	printf '%s\n' "$counters" | awk '
		$1 ~ /^[0-9]+$/ {seen += $1; rules++} END {exit !(rules == 2 && seen == 0)}
	' || { printf '%s\n' "$counters"; fail "WAN received rejected traffic to $blocked_dst"; }
	ip netns exec wan iptables -w -D INPUT -d "$blocked_dst" -j DIRECT_SOURCE_SEEN
	ip netns exec wan iptables -w -F DIRECT_SOURCE_SEEN
	ip netns exec wan iptables -w -X DIRECT_SOURCE_SEEN
)

reject_direct_source() {
	expect_no_direct_source_delivery "$3" probe_direct_source "$@"
}

# Keep a single unconnected socket while the intercepted destinations change.
probe_mixed_direct_source_udp() { # expected Direct peer, client source port
	ip netns exec client python3 - "$1" "$2" <<'PY' || fail "one UDP socket did not preserve mixed Direct, SOCKS and Block routes with Direct peer $1"
import socket, sys

direct_peer, source_port = sys.argv[1:]
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.bind(("192.168.77.10", int(source_port)))
    s.settimeout(2)
    for i, (host, port, peer) in enumerate((
        ("198.51.100.4", 3978, direct_peer),     # explicit Direct
        ("198.51.100.5", 3978, "198.51.100.2"),  # SOCKS
        ("198.51.100.7", 3978, None),            # Block
        ("198.51.100.4", 3978, direct_peer),     # explicit Direct again
        ("198.51.100.3", 3978, direct_peer),     # Split default
        ("198.51.100.4", 3980, "198.51.100.2"),  # same host, UDP port rule instead
        ("198.51.100.4", 3978, direct_peer),     # same host, explicit Direct still wins
    )):
        destination = (host, port)
        payload = f"direct-source-mixed-{i}-{host}:{port}".encode()
        s.sendto(payload, destination)
        try:
            reply, sender = s.recvfrom(1024)
        except (TimeoutError, ConnectionRefusedError) as err:
            if peer is not None:
                raise AssertionError(f"{destination}: no reply from expected WAN peer {peer}") from err
        else:
            assert peer is not None, (destination, "unexpected response", sender, reply)
            expected = payload + f" {peer} {host}:{port}".encode()
            assert sender == destination and reply == expected, (destination, sender, reply, expected)
PY
}

apply_direct_source_policy() { # optional binding, phase label
	api_get config | python3 -c '
import json, sys
c = json.load(sys.stdin)
c["dns"].pop("bypass_sources", None)
c["clients"] = [
    {"name": "Inherit source", "mac": "02:00:00:00:77:10", "ip": "192.168.77.10", "mode": "split"},
    {"name": "Use system source", "mac": "02:00:00:00:78:10", "ip": "192.168.78.10", "mode": "split"},
    {"name": "Full Direct", "mac": "02:00:00:00:78:11", "ip": "192.168.78.11",
     "mode": "full", "target": "direct"},
    {"name": "Off", "mac": "02:00:00:00:77:11", "ip": "192.168.77.11", "mode": "off"},
]
if sys.argv[1]:
    c["networks"][0]["direct_source_ipv4"] = sys.argv[1]
    c["clients"][1]["direct_source_ipv4"] = "system"
for cn in c["connections"]:
    if cn["id"] == "socks":
        cn["fallback"] = "direct"
c["groups"] = [
    {"name": "UDP port to SOCKS", "target": "socks", "udp_ports": ["3980"]},
    {"name": "Explicit Direct", "target": "direct", "entries": ["198.51.100.4/32"]},
    {"name": "SOCKS", "target": "socks", "entries": ["198.51.100.4/31", "198.51.100.8/32"]},
    {"name": "Block", "target": "block", "entries": ["198.51.100.7/32", "ads.test"]},
    {"name": "Direct after Block", "target": "direct", "entries": ["198.51.100.6/31"]},
]
print(json.dumps(c))
' "$1" | multi_lan_apply "$2"
}

probe_device_routes() ( # device mode on lan78, fresh source port base
	marker=$(api_get 'journal/routes?limit=1' | python3 -c '
import json, sys
p = json.load(sys.stdin)
print(p["generation"], p["entries"][0]["id"])
') || fail "device routing journal marker ($1)"
	peer78=198.51.100.2 dns_ns=client dns_ip=192.168.77.11
	if [ "$1" = off ]; then
		peer78=192.168.78.10 dns_ns=client78 dns_ip=192.168.78.10
	fi
	probe_direct_source client   192.168.77.10 198.51.100.5 /tmp/fallback-http.log 198.51.100.2 "$2"
	probe_direct_source client78 192.168.78.10 198.51.100.5 /tmp/fallback-http.log "$peer78" "$(($2 + 1))"
	probe_direct_source client   192.168.77.11 198.51.100.5 /tmp/fallback-http.log 192.168.77.11 "$(($2 + 2))"
	if [ "$1" = off ]; then
		probe_direct_source client78 192.168.78.10 198.51.100.7 /tmp/first-udp-http.log 192.168.78.10 "$(($2 + 5))"
	fi
	dns_port=$(($2 + 3))
	for transport in udp tcp; do
		dig_transport=+notcp
		[ "$transport" = udp ] || dig_transport=+tcp
		dns_name="device-$2-$transport.ads.test"
		answer=$(ip netns exec "$dns_ns" dig "$dig_transport" +ignore -b "$dns_ip#$dns_port" +short +time=2 +tries=1 \
			@198.51.100.3 "$dns_name" A) || fail "$transport DNS query from Off device $dns_ip"
		[ "$answer" = 0.0.0.0 ] || fail "Off device $dns_ip $transport DNS was not blocked: '$answer'"
		dns_port=$((dns_port + 1))
	done

	# All journaled flows are recorded before the probes receive replies.
	# Match by client IP, not source port: REDIRECT can remap the TCP port.
	api_get 'journal/routes?limit=50' | python3 -c '
from collections import Counter
import json, sys
marker, mode, base, dns_ip = sys.argv[1:]
generation, last_id = marker.split()
last_id = int(last_id)
p = json.load(sys.stdin)
entries = p["entries"]
assert p["generation"] == generation and entries, p
assert not p["has_more"] or entries[-1]["id"] <= last_id, "device journal window truncated"
fresh = [e for e in entries if e["id"] > last_id]

def client_ip(e):
    return e.get("client", "").split(":", 1)[0]

dns_names = {f"device-{base}-{transport}.ads.test" for transport in ("udp", "tcp")}
dns = [e for e in fresh if e.get("host") in dns_names]
want_dns = [(name, dns_ip, "dns", "block", "manual") for name in dns_names]
assert Counter((e.get("host"), client_ip(e), e.get("network"), e.get("outbound"), e.get("source"))
               for e in dns) == Counter(want_dns), dns

dst = "198.51.100.5"
probe_clients = {"192.168.77.10", "192.168.77.11", "192.168.78.10"}
targets = {dst, "198.51.100.7"}
app = [e for e in fresh if e.get("host") not in dns_names
       and (client_ip(e) in probe_clients or e.get("ip") in targets or e.get("host") in targets)]
clients = ["192.168.77.10"]
if mode == "split":
    clients.append("192.168.78.10")
want = [(c, n, "socks", dst) for c in clients for n in ("tcp", "udp")]
assert Counter((client_ip(e), e.get("network"), e.get("outbound"), e.get("ip"))
               for e in app) == Counter(want), app
' "$marker" "$1" "$2" "$dns_ip" || fail "device routing journal ($1, source port base $2)"
)

# Exercise ordinary TPROXY with a fresh flow for each route.
apply_direct_source_policy '' 'apply mixed routes without source binding'
probe_direct_source client  192.168.77.10 198.51.100.4 /tmp/steam.log          198.51.100.1 22419
probe_device_routes split 22430
reject_direct_source client 192.168.77.10 198.51.100.7 /tmp/first-udp-http.log reject       22422
ok "fresh TCP and UDP flows follow Direct, SOCKS and Block routes without Direct source binding"

# Change only the selected device; leave the participating network and peer policies intact.
api_get config | python3 -c '
import json, sys
c = json.load(sys.stdin)
next(client for client in c["clients"] if client["ip"] == "192.168.78.10")["mode"] = "off"
print(json.dumps(c))
' | multi_lan_apply 'turn one Split device Off'
probe_device_routes off 22440
ok "Off bypasses the SOCKS and Block application routes but still logs DNS blocks over UDP and TCP"

ip addr add 198.51.100.50/24 dev veth-w
apply_direct_source_policy 198.51.100.50 'apply Direct source policy'
probe_direct_source client   192.168.77.10 198.51.100.4 /tmp/steam.log          198.51.100.50 22400 &
DIRECT_SOURCE_PID=$!
probe_direct_source client78 192.168.78.10 198.51.100.4 /tmp/steam.log          198.51.100.1  22401
wait "$DIRECT_SOURCE_PID"
probe_direct_source client   192.168.77.10 198.51.100.3 /tmp/http.log           198.51.100.50 22402
probe_direct_source client78 192.168.78.10 198.51.100.3 /tmp/http.log           198.51.100.1  22403
probe_device_routes split 22450
probe_direct_source wan      198.51.100.2  198.51.100.7 /tmp/first-udp-http.log 198.51.100.2  22408
reject_direct_source client   192.168.77.10 198.51.100.7 /tmp/first-udp-http.log reject 22409
reject_direct_source client78 192.168.78.10 198.51.100.7 /tmp/first-udp-http.log reject 22410
ok "Direct source inheritance and system reset cover explicit Direct and split default without bypassing SOCKS or the overlapping Block"

expect_no_direct_source_delivery 198.51.100.7 probe_mixed_direct_source_udp 198.51.100.50 22420
ok "one unconnected UDP socket follows mixed routes across destinations and ports with Direct source binding"

# Use the same SOCKS-selected destination to distinguish Full and Off from Split.
probe_direct_source client78 192.168.78.11 198.51.100.5 /tmp/fallback-http.log 198.51.100.50 22414
probe_direct_source client   192.168.77.11 198.51.100.5 /tmp/fallback-http.log 192.168.77.11  22415
ok "Full Direct inherits the binding for TCP and UDP; Off keeps the original client source"

ip addr del 198.51.100.50/24 dev veth-w
reject_direct_source client  192.168.77.10 198.51.100.4 /tmp/steam.log reject 22411
probe_direct_source client78 192.168.78.10 198.51.100.4 /tmp/steam.log 198.51.100.1  22412
ip addr add 198.51.100.50/24 dev veth-w
probe_direct_source client   192.168.77.10 198.51.100.4 /tmp/steam.log 198.51.100.50 22413
ok "removed Direct source emits no WAN traffic; system access continues and re-adding the binding restores new flows without Apply"

# Reject only new TCP connections to the SOCKS listener, including health
# probes. Keep all other WAN services up and remove the rule before recovery.
waitfor "/api/status" '"socks":{"ok":true' 15 || fail "SOCKS primary did not become healthy"
probe_direct_source client 192.168.77.10 198.51.100.8 /tmp/first-tcp-http.log 198.51.100.2 22406
(
	socks_outage() {
		ip netns exec wan iptables -w "$1" INPUT -d 198.51.100.6/32 -p tcp --syn --dport 1080 \
			-j REJECT --reject-with tcp-reset
	}
	socks_outage -I
	trap 'socks_outage -D' 0
	waitfor "/api/status" '"socks":{"active":"direct"' 15 || fail "SOCKS did not switch to Direct"
	probe_direct_source client   192.168.77.10 198.51.100.8 /tmp/first-tcp-http.log 198.51.100.50 22416
	probe_direct_source client78 192.168.78.10 198.51.100.8 /tmp/first-tcp-http.log 198.51.100.1  22417
)
waitfor "/api/status" '"socks":{"active":"socks"' 15 || fail "SOCKS did not recover to primary"
probe_direct_source client 192.168.77.10 198.51.100.8 /tmp/first-tcp-http.log 198.51.100.2 22418
ok "fresh TCP and UDP flows follow SOCKS to bound or system Direct on live failover and return to SOCKS after recovery"

multi_lan_apply 'restore baseline' </tmp/multi-lan-baseline.json
ip addr del 198.51.100.50/24 dev veth-w
kill "$UDP_PID"
wait "$UDP_PID" || true
ok "removing one ingress via Apply stops intercepting new flows there without changing interception on the primary"

# --- Unnumbered ingress remains configured but receives no interception rules.
# The client sends direct frames to the router MAC with a static neighbor, so
# success proves the path bypasses REDIRECT/TPROXY while the primary keeps working.
ip netns add client76
ip link add lan76 type veth peer name eth0 netns client76
ip link set lan76 up
# Provide a return route before the unnumbered link has a connected subnet.
ip route replace 192.168.76.10/32 dev lan76
ip -n client76 link set eth0 address 02:00:00:00:76:10
ip -n client76 link set eth0 up
ip -n client76 link set lo up
ip -n client76 addr add 192.168.76.10/24 dev eth0
ip -n wan route add 192.168.76.0/24 via 198.51.100.1
echo 0 >/proc/sys/net/ipv4/conf/all/rp_filter
echo 0 >/proc/sys/net/ipv4/conf/lan76/rp_filter
echo 0 >/proc/sys/net/ipv4/conf/veth-w/rp_filter
ROUTER76_MAC=$(cat /sys/class/net/lan76/address)
ip -n client76 route add 198.51.100.3/32 dev eth0
ip -n client76 neigh replace 198.51.100.3 lladdr "$ROUTER76_MAC" dev eth0 nud permanent
# Pin the return direction too. lan76 has no IPv4 address, so a router ARP
# request carries a zero sender and the client answers it through the RFC 2131
# duplicate-address-detection branch; a static neighbor keeps this test about
# interception instead of depending on that resolution path.
ip neigh replace 192.168.76.10 lladdr 02:00:00:00:76:10 dev lan76 nud permanent

python3 -c '
import json, sys
c = json.load(sys.stdin)
c["lan"]["additional_interfaces"] = ["lan76"]
c["lan"]["wan"] = "veth-w"
c["intercept"]["mode"] = "tproxy"
c["networks"][0]["cidr"] = "192.168.0.0/16"
c["dns"]["bypass_sources"] = ["192.168.77.11"]
print(json.dumps(c))
' </tmp/multi-lan-baseline.json >/tmp/unnumbered-config.json
multi_lan_apply 'add unnumbered ingress' </tmp/unnumbered-config.json
if iptables-save | grep -q ' -i lan76 '; then
	iptables-save | grep ' -i lan76 '
	fail "unnumbered ingress received interception rules"
fi

# A failure here must name the direction that broke: counters show whether the
# query left the unnumbered ingress, dnsmasq shows whether it arrived, and the
# conntrack rows and neighbor states show whether the reply came back.
unnumbered_diag() { # failing probe
	echo "--- unnumbered ingress diagnostic: $1"
	ip -s link show lan76
	ip -s link show veth-w
	ip neigh show dev lan76
	ip route show table all | grep -E '192\.168\.76|198\.51\.100' || true
	iptables-save -c
	cat /proc/net/nf_conntrack 2>/dev/null | grep -E '192\.168\.76\.10|198\.51\.100\.3' | tail -20 || true
	ip netns exec client76 ip -s link show eth0
	ip netns exec client76 ip neigh show
	ip netns exec client76 ip route show
	tail -20 /tmp/dnsmasq.log
}
unnumbered_direct_dns() { # transport, unique name
	answer=$(ip netns exec client76 dig "$1" +short +time=2 +tries=1 @198.51.100.3 "$2" A) || {
		unnumbered_diag "direct DNS $1 $2"
		fail "direct DNS $1 from unnumbered ingress"
	}
	[ "$answer" = "198.51.100.2" ] || fail "direct DNS $1 from unnumbered ingress: '$answer'"
	grep -Fq "query[A] $2 from 192.168.76.10" /tmp/dnsmasq.log || {
		unnumbered_diag "dnsmasq did not log $2"
		fail "direct DNS $1 did not bypass the router resolver"
	}
}
unnumbered_direct_dns +notcp unnumbered-udp.ads.test
unnumbered_direct_dns +tcp unnumbered-tcp.ads.test
ip netns exec client76 curl -fsS -m 3 --noproxy '*' --interface 192.168.76.10 \
	'http://198.51.100.3/?unnumbered=direct' >/dev/null || {
	unnumbered_diag "HTTP direct"
	fail "HTTP from unnumbered ingress"
}
awk '$1 == "192.168.76.10" && $7 == "/?unnumbered=direct" {found=1} END {exit !found}' /tmp/http.log ||
	fail "unnumbered ingress HTTP was intercepted instead of forwarded"
ok "unnumbered ingress passes UDP/TCP DNS and HTTP directly with no rules"

# A default-route port is never activated even when directly configured.
# The dedicated table gives the runtime snapshot real IPv4 default-route
# evidence without changing the forwarding table used by the probes.
ip route replace default via 198.51.100.2 dev veth-w table 4242
python3 -c '
import json, sys
c = json.load(sys.stdin)
c["lan"]["additional_interfaces"] = ["lan76", "veth-w"]
c["lan"]["wan"] = "none0"
print(json.dumps(c))
' </tmp/unnumbered-config.json | multi_lan_apply 'add default-route port'
if iptables-save | grep -q ' -i veth-w '; then
	iptables-save | grep ' -i veth-w '
	fail "default-route port received interception rules"
fi
unnumbered_direct_dns +notcp unnumbered-uplink.ads.test
multi_lan_apply 'remove default-route port' </tmp/unnumbered-config.json
ip route del default via 198.51.100.2 dev veth-w table 4242
ok "default-route port stays ineligible and direct when configured"

# The address appears: only the eligible interfaces gain rules, and the
# neighboring numbered LAN keeps intercepting.
# Drop the pinned neighbor first: the numbered ingress must resolve the client
# dynamically so the ARP reader sees a completed (0x2) entry.
ip neigh del 192.168.76.10 dev lan76
ip addr add 192.168.76.1/24 dev lan76
# A dynamic completed neighbor (0x2) is what the ARP reader accepts; a
# permanent entry (0x6) would never make the Off exclusion testable.
ping -c1 -W1 192.168.76.10 >/dev/null || fail "router cannot ARP the numbered ingress client"
wait_ingress lan76 present || { iptables-save; fail "numbered ingress did not gain rules"; }
answer=$(ip netns exec client76 dig +short +time=2 +tries=1 @198.51.100.3 numbered.ads.test A)
[ "$answer" = "0.0.0.0" ] || fail "numbered ingress DNS: '$answer'"
# A blocked name is answered locally, so prove upstream use with another name.
answer=$(ip netns exec client76 dig +short +time=2 +tries=1 @198.51.100.3 numbered.example.test A)
[ "$answer" = "198.51.100.2" ] || fail "numbered ingress upstream DNS: '$answer'"
grep -Fq "query[A] numbered.example.test from 198.51.100.1" /tmp/dnsmasq.log ||
	fail "numbered ingress DNS did not use the router resolver"
ip netns exec client76 curl -fsS -m 3 --noproxy '*' --interface 192.168.76.10 \
	'http://198.51.100.3/?unnumbered=numbered' >/dev/null ||
	fail "HTTP from newly numbered ingress"
awk '$1 == "198.51.100.1" && $7 == "/?unnumbered=numbered" {found=1} END {exit !found}' /tmp/http.log ||
	fail "newly numbered ingress HTTP did not use the proxy"
answer=$(ip netns exec client dig +short +time=2 +tries=1 @198.51.100.3 primary-still.ads.test A)
[ "$answer" = "0.0.0.0" ] || fail "primary ingress lost interception: '$answer'"
ok "address appearance enables only that ingress while the primary keeps intercepting"

# An ingress-scoped Off client bypasses application interception but not DNS.
api_get config | python3 -c '
import json, sys
c = json.load(sys.stdin)
c["clients"] = [{"name": "Unnumbered off", "mac": "02:00:00:00:76:10", "mode": "off"}]
print(json.dumps(c))
' | multi_lan_apply 'add off client'
wait_ingress lan76 present || fail "off-client rules are missing"
for i in $(seq 1 30); do
	if iptables -w -t nat -C KEENPROXY_TCP -i lan76 -s 192.168.76.10/32 -j RETURN 2>/dev/null; then break; fi
	sleep 0.2
done
iptables -w -t nat -C KEENPROXY_TCP -i lan76 -s 192.168.76.10/32 -j RETURN 2>/dev/null ||
	{ iptables-save; fail "ingress-scoped Off bypass is missing"; }
ip netns exec client76 curl -fsS -m 3 --noproxy '*' --interface 192.168.76.10 \
	'http://198.51.100.3/?unnumbered=off' >/dev/null ||
	fail "HTTP from Off client"
awk '$1 == "192.168.76.10" && $7 == "/?unnumbered=off" {found=1} END {exit !found}' /tmp/http.log ||
	fail "Off client was intercepted"
answer=$(ip netns exec client76 dig +short +time=2 +tries=1 @198.51.100.3 off.ads.test A)
[ "$answer" = "0.0.0.0" ] || fail "Off client lost DNS interception: '$answer'"
multi_lan_apply 'remove off client' </tmp/unnumbered-config.json
ok "Off is ingress-scoped and leaves DNS interception active"

# The address disappears: rules retire while the primary and direct path stay.
ip addr del 192.168.76.1/24 dev lan76
# Removing the last IPv4 address flushes the link's routes. Restore the
# fixture's return route and neighbor before probing the unnumbered link.
ip route replace 192.168.76.10/32 dev lan76
ip neigh replace 192.168.76.10 lladdr 02:00:00:00:76:10 dev lan76 nud permanent
wait_ingress lan76 absent || { iptables-save; fail "unnumbered ingress kept rules after address removal"; }
unnumbered_direct_dns +notcp unnumbered-removed.ads.test
ip netns exec client76 curl -fsS -m 3 --noproxy '*' --interface 192.168.76.10 \
	'http://198.51.100.3/?unnumbered=removed' >/dev/null ||
	fail "HTTP after ingress address removal"
awk '$1 == "192.168.76.10" && $7 == "/?unnumbered=removed" {found=1} END {exit !found}' /tmp/http.log ||
	fail "removed ingress still intercepted"
answer=$(ip netns exec client dig +short +time=2 +tries=1 @198.51.100.3 primary-after.ads.test A)
[ "$answer" = "0.0.0.0" ] || fail "primary ingress lost interception after removal: '$answer'"
ok "address removal retires rules without falling back to the primary"

multi_lan_apply 'restore baseline after unnumbered probes' </tmp/multi-lan-baseline.json
ip netns del client76
ip link del lan76 2>/dev/null || true
ip -n wan route del 192.168.76.0/24 via 198.51.100.1
ip route del 192.168.76.10/32 dev lan76 2>/dev/null || true

# --- Shutdown removes all interception owned by KeenProxy
kill -TERM $KPID
wait $KPID || true
if iptables-save | grep -q KEENPROXY; then
	iptables-save | grep KEENPROXY
	fail "interception rules remain after shutdown"
fi
ok "SIGTERM removed all KEENPROXY rules"
# --- Optional NDM callback: emulate only the firmware socket and callback launch.
# Polling above ran on a non-NDM instance. Here an hour-long interval proves
# that the real generated shell hook, rather than polling, repairs traffic.
mkdir -p /opt/bin /opt/etc/keenproxy /opt/etc/ndm /var/run
cp "$KEENPROXY" /opt/bin/keenproxy
# Copy the entire saved snapshot only after its writer has stopped.
cp /tmp/config.yaml /opt/etc/keenproxy/config.yaml
mkdir -p -m 700 /opt/etc/keenproxy/config.yaml.store
cp -R /tmp/config.yaml.store/. /opt/etc/keenproxy/config.yaml.store/
# The same /opt layout can be used without NDM (for example OpenWrt/Entware).
# It must create no hook state and still repair through the periodic watchdog.
/opt/bin/keenproxy -config /opt/etc/keenproxy/config.yaml -rule-sets /tmp/portable/rule-sets -watch 1s \
    -iptables /usr/sbin/iptables -iptables-restore /usr/sbin/iptables-restore >/tmp/keenproxy-portable.log 2>&1 &
KPID=$!
waitfor "/api/status" '"firewall":true' 10 || { cat /tmp/keenproxy-portable.log; fail "non-NDM managed instance did not start"; }
[ ! -e /opt/etc/ndm/netfilter.d/99-keenproxy.sh ] || fail "hook installed without NDM"
[ ! -e /var/run/keenproxy/netfilter ] || fail "event state created without NDM"
iptables -t nat -D PREROUTING -j KEENPROXY_TCP
waitfor '/api/journal/audit?actor=watchdog' '"trigger":"watchdog"' 5 || fail "non-NDM managed polling did not repair"
iptables -t nat -C PREROUTING -j KEENPROXY_TCP || fail "non-NDM managed repair left missing jump"
ip netns exec client curl -s -m 5 -o /dev/null http://198.51.100.3/ || fail "HTTP after non-NDM managed polling"
kill -TERM "$KPID"
wait "$KPID"
ok "managed Linux without NDM creates no hook and retains polling recovery"
python3 -u - <<'PY' >/tmp/ndm-fixture.log 2>&1 &
import socket,time
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
s.bind('/var/run/ndm.core.socket')
s.listen()
time.sleep(120)
PY
NDMPID=$!
for i in $(seq 1 20); do
    [ -S /var/run/ndm.core.socket ] && break
    sleep 0.1
done
/opt/bin/keenproxy -config /opt/etc/keenproxy/config.yaml -rule-sets /tmp/event-rule-sets -watch 1h \
    -iptables /usr/sbin/iptables -iptables-restore /usr/sbin/iptables-restore >/tmp/keenproxy-event.log 2>&1 &
KPID=$!
for i in $(seq 1 50); do
    iptables -t nat -C PREROUTING -j KEENPROXY_TCP 2>/dev/null && break
    kill -0 "$KPID" 2>/dev/null || { cat /tmp/keenproxy-event.log; fail "event instance exited"; }
    sleep 0.2
done
HOOK=/opt/etc/ndm/netfilter.d/99-keenproxy.sh
[ -x "$HOOK" ] || { cat /tmp/keenproxy-event.log; fail "NDM hook not installed"; }
iptables -t nat -D PREROUTING -j KEENPROXY_TCP
iptables -t nat -F KEENPROXY_TCP
iptables -t nat -X KEENPROXY_TCP
type=ip6tables table=nat sh "$HOOK"
type=iptables table=raw sh "$HOOK"
if iptables -t nat -C PREROUTING -j KEENPROXY_TCP 2>/dev/null; then
    fail "irrelevant callback repaired IPv4 NAT"
fi
type=iptables table=nat sh "$HOOK"
for i in $(seq 1 30); do
    iptables -t nat -C PREROUTING -j KEENPROXY_TCP 2>/dev/null && break
    sleep 0.1
done
iptables -t nat -C PREROUTING -j KEENPROXY_TCP 2>/dev/null || { cat /tmp/keenproxy-event.log; fail "NDM callback did not restore missing chain"; }
ip netns exec client curl -s -m 5 -o /dev/null http://198.51.100.3/ || fail "HTTP after NDM event recovery"
api_get 'journal/audit?actor=watchdog' | python3 -c 'import json,sys; events=json.load(sys.stdin)["entries"]; assert any(e.get("firewall",{}).get("trigger")=="netfilter_hook" and e["firewall"]["outcome"]=="restored" and e["firewall"].get("duration_ms",-1)>=0 for e in events)' || fail "event recovery source or verification is missing"
if grep -Eq 'checking firewall after netfilter event|interception rules restored and verified|interception rule check failed' /tmp/keenproxy-event.log; then fail "successful event recovery duplicated into system log"; fi
ok "NDM callback restores a deleted chain and HTTP before the one-hour poll"
kill -TERM "$KPID"
wait "$KPID"
[ ! -e "$HOOK" ] || fail "owned NDM hook remains after stop"
[ ! -e /var/run/keenproxy/netfilter/changed ] || fail "event marker remains after stop"
ok "NDM lifecycle cleanup is safe"

# --- NDMS group scoping: move a pinned client between two router policies
# without applying new KeenProxy config, then remove its participation.
RCI=/tmp/ndms-rci
mkdir -p "$RCI/rci/show/ip" "$RCI/rci/show/rc/ip"
printf '%s\n' '{"media":{},"region":{},"no-vpn":{}}' >"$RCI/rci/show/ip/policy"
ndms_host_policy() {
    file="$RCI/rci/show/rc/ip/hotspot"
    printf '{"host":[{"mac":"02:00:00:00:77:10","policy":"%s"}]}\n' "$1" >"$file.new"
    mv "$file.new" "$file"
}
ndms_host_policy media
python3 -u -m http.server 79 --bind 127.0.0.1 --directory "$RCI" >/tmp/ndms-rci.log 2>&1 &
RCIPID=$!
for i in $(seq 1 30); do
    curl -fsS http://127.0.0.1:79/rci/show/ip/policy >/dev/null 2>&1 && break
    sleep 0.1
done
curl -fsS http://127.0.0.1:79/rci/show/ip/policy >/dev/null || fail "synthetic RCI did not start"
cat >/tmp/ndms-config.yaml <<YAML
lan: {interface: br0}
intercept: {mode: redirect}
geoip: {file: /tmp/geo.mmdb}
connections:
  - {id: ss, type: link, link: "$SS"}
  - {id: vless, type: link, link: "vless://11111111-2222-3333-4444-555555555555@198.51.100.2:8443?type=tcp"}
ndms_profiles: [{id: media}, {id: region}]
groups:
  - {name: Media, target: vless, entries: ["hidden.test"], ndms_profiles: [media]}
  - {name: Region, target: ss, countries: [RU], except: true, ndms_profiles: [region]}
networks:
  - {name: LAN, cidr: 192.168.77.0/24, mode: split}
clients:
  - {name: Pinned client, mac: "02:00:00:00:77:10", ip: 192.168.77.10}
YAML
$KEENPROXY -config /tmp/ndms-config.yaml -rule-sets /tmp/ndms-rule-sets -watch 1s \
    -iptables /usr/sbin/iptables -iptables-restore /usr/sbin/iptables-restore >/tmp/keenproxy-ndms.log 2>&1 &
KPID=$!
waitfor "/api/status" '"firewall":true' 10 ||
    { cat /tmp/keenproxy-ndms.log; fail "NDMS mapping instance did not start"; }
waitfor "/api/ndms-policy" '"state":"ready"' 5 ||
    { cat /tmp/keenproxy-ndms.log /tmp/ndms-rci.log; fail "NDMS membership was not accepted"; }
ndms_expect_tunnel() {
    pattern="inbound/$1.*203.0.113.81"
    before=$(grep -c "$pattern" /tmp/sbserver.log || true)
    for i in $(seq 1 15); do
        if ip netns exec client curl -fsS -m 2 --noproxy '*' -H 'Host: hidden.test' \
            http://203.0.113.81/ >/dev/null 2>&1 &&
            [ "$(grep -c "$pattern" /tmp/sbserver.log || true)" -gt "$before" ]; then
            return
        fi
        sleep 0.2
    done
    cat /tmp/keenproxy-ndms.log
    fail "NDMS policy did not send hidden.test through $1"
}
ndms_expect_tunnel vless
ndms_host_policy region
ndms_expect_tunnel shadowsocks
ok "moving a client between NDMS policies changes the matching group and tunnel"

# Give the Off client a direct return path and verify its original source
# reaches the WAN, despite the participating subnet.
ip -n wan route add 192.168.77.10/32 via 198.51.100.1
ndms_host_policy no-vpn
for i in $(seq 1 15); do
    ip netns exec client curl -fsS -m 2 --noproxy '*' \
        'http://198.51.100.3/?ndms=off' >/dev/null 2>&1 || true
    grep -q '^192\.168\.77\.10 .*GET /?ndms=off ' /tmp/http.log && break
    sleep 0.2
done
grep -q '^192\.168\.77\.10 .*GET /?ndms=off ' /tmp/http.log ||
    { cat /tmp/keenproxy-ndms.log; fail "unmapped NDMS policy did not bypass the split subnet"; }
ok "an unmapped NDMS policy turns off participation inside an active subnet"
kill -TERM "$KPID"
wait "$KPID"
kill "$RCIPID"
kill "$NDMPID"

# The same proxy is reachable via the normal WAN and a second router device.
# Its inbound log identifies the actual transport source; a healthy WAN makes
# a missing device binding observable instead of masking it as an outage.
ip link add kp-carrier type veth peer name carrier-peer netns wan
ip addr add 192.0.2.1/24 dev kp-carrier
ip link set kp-carrier up
ip -n wan addr add 192.0.2.2/24 dev carrier-peer
ip -n wan link set carrier-peer up
ip route add 198.51.100.2/32 dev veth-w src 198.51.100.1
ip route add 198.51.100.2/32 via 192.0.2.2 dev kp-carrier src 192.0.2.1 metric 50
# The WireGuard endpoint pauses when its namespace has no default interface.
ip -n wan route add default via 198.51.100.1 dev eth0
# Both paths deliberately terminate at the same address. Reverse path
# filtering would reject the alternate path's reply before testing binding.
router_rpf=$(cat /proc/sys/net/ipv4/conf/all/rp_filter)
wan_rpf=$(ip netns exec wan cat /proc/sys/net/ipv4/conf/all/rp_filter)
echo 0 >/proc/sys/net/ipv4/conf/all/rp_filter
echo 0 >/proc/sys/net/ipv4/conf/kp-carrier/rp_filter
ip netns exec wan sh -c 'echo 0 >/proc/sys/net/ipv4/conf/all/rp_filter; echo 0 >/proc/sys/net/ipv4/conf/carrier-peer/rp_filter'
iptables -t mangle -A POSTROUTING -o veth-w -d 198.51.100.2 -p tcp --dport 8443
for device in veth-w kp-carrier; do
    iptables -t mangle -A POSTROUTING -o "$device" -d 198.51.100.2 -p udp --dport 51820
done
carrier_packets() {
    iptables -t mangle -L POSTROUTING -nvx |
        awk -v device="$1" -v port="dpt:$2" '$6 == device && $8 == "198.51.100.2" && $NF == port {print $1}'
}
curl -sS --noproxy '*' --connect-timeout 2 -o /dev/null telnet://198.51.100.2:8443 --max-time 1 2>/dev/null || :
wan_packets=$(carrier_packets veth-w 8443)
[ "$wan_packets" -gt 0 ] || fail "router carrier WAN positive control did not send packets"
# Generate disposable key pairs instead of committing private keys.
carrier_wg_server_private=$(wg genkey)
carrier_wg_server_public=$(printf '%s\n' "$carrier_wg_server_private" | wg pubkey)
carrier_wg_client_private=$(wg genkey)
carrier_wg_client_public=$(printf '%s\n' "$carrier_wg_client_private" | wg pubkey)
cat >/tmp/carrier-wg-server.json <<JSON
{
  "log": {"level": "debug"},
  "endpoints": [{
    "type": "wireguard",
    "tag": "wg-server",
    "address": ["10.219.0.1/24"],
    "listen_port": 51820,
    "private_key": "$carrier_wg_server_private",
    "peers": [{
      "public_key": "$carrier_wg_client_public",
      "allowed_ips": ["10.219.0.2/32"]
    }]
  }],
  "outbounds": [{"type": "direct"}]
}
JSON
ip netns exec wan /work/sbserver /tmp/carrier-wg-server.json >/tmp/carrier-wg.log 2>&1 &
CWGPID=$!
# Listen mode is eager, but the TUN-up event binds its socket asynchronously.
# Check the IPv4 socket in WAN directly before the client can send a handshake.
carrier_wg_listening() {
    ip netns exec wan awk -v port="$(printf '%04X' 51820)" \
        '$2 ~ (":" port "$") && $4 == "07" { found = 1; exit } END { exit !found }' /proc/net/udp
}
for i in $(seq 1 50); do
    kill -0 "$CWGPID" 2>/dev/null || { cat /tmp/carrier-wg.log; fail "WireGuard fixture stopped"; }
    carrier_wg_listening && break
    sleep 0.2
done
carrier_wg_listening || { cat /tmp/carrier-wg.log; fail "WireGuard fixture is not listening on IPv4 UDP port 51820"; }
python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.sendto(b"counter",("198.51.100.2",51820))'
wan_udp=$(carrier_packets veth-w 51820)
[ "$wan_udp" -gt 0 ] || fail "router carrier WAN positive control did not send UDP"
cat >/tmp/carrier-config.yaml <<YAML
lan: {interface: br0}
intercept: {mode: redirect}
connections:
  - id: carrier
    type: singbox
    outbound: {type: direct, bind_interface: kp-carrier}
  - id: child
    type: link
    link: "vless://11111111-2222-3333-4444-555555555555@198.51.100.2:8443?type=tcp"
    detour: carrier
  - id: wg-child
    type: wireguard
    detour: carrier
    wireguard:
      address: ["10.219.0.2/32"]
      private_key: "$carrier_wg_client_private"
      peer:
        endpoint: "198.51.100.2:51820"
        public_key: "$carrier_wg_server_public"
        allowed_ips: ["203.0.113.80/32"]
groups:
  - {name: Carrier test, target: child, entries: ["hidden.test"]}
  - {name: WireGuard carrier test, target: wg-child, entries: ["wg-carrier.test"]}
networks:
  - {name: LAN, cidr: 192.168.77.0/24, mode: split}
YAML
$KEENPROXY -config /tmp/carrier-config.yaml -rule-sets /tmp/carrier-rule-sets \
    -iptables /usr/sbin/iptables -iptables-restore /usr/sbin/iptables-restore >/tmp/keenproxy-carrier.log 2>&1 &
KPID=$!
waitfor "/api/status" '"firewall":true' 10 ||
    { cat /tmp/keenproxy-carrier.log; fail "router carrier instance did not start"; }
api /api/config >/tmp/carrier-before.json
python3 - /tmp/carrier-before.json >/tmp/carrier-invalid.json <<'PY'
import json, sys

with open(sys.argv[1]) as f:
    cfg = json.load(f)
next(c for c in cfg["connections"] if c["id"] == "carrier")["disabled"] = True
cfg["connections"].append({
    "id": "invalid", "type": "singbox", "detour": "carrier",
    "outbound": {"type": "anytls", "server": "198.51.100.2", "server_port": 443, "password": "test-password"},
})
json.dump(cfg, sys.stdout)
PY
code=$(curl -sS -m 5 -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    -X PUT --data-binary @/tmp/carrier-invalid.json -o /tmp/carrier-rejection.json \
    -w '%{http_code}' http://127.0.0.1:8086/api/config)
[ "$code" = 422 ] && grep -q 'core rejected connection parameters: check type, required fields, and keys' /tmp/carrier-rejection.json ||
    { cat /tmp/carrier-rejection.json; fail "direct PUT accepted an invalid transport behind a disabled carrier"; }
api /api/config >/tmp/carrier-after.json
cmp /tmp/carrier-before.json /tmp/carrier-after.json || fail "rejected PUT changed the applied configuration"
carrier_request() {
    ip netns exec client curl -fsS -m 3 --noproxy '*' -H 'Host: hidden.test' http://203.0.113.81/ >/dev/null 2>&1
}
carrier_wg_request() {
    ip netns exec client curl -fsS -m 5 --noproxy '*' -H 'Host: wg-carrier.test' http://203.0.113.80/ >/dev/null 2>&1
}
carrier_request && grep -q 'inbound/vless.*192.0.2.1:' /tmp/sbserver.log ||
    { cat /tmp/keenproxy-carrier.log /tmp/sbserver.log; fail "VLESS did not use the selected router interface"; }
[ "$(carrier_packets veth-w 8443)" -eq "$wan_packets" ] || fail "VLESS used WAN with its router interface active"
carrier_wg_request && [ "$(carrier_packets kp-carrier 51820)" -gt 0 ] ||
    { cat /tmp/keenproxy-carrier.log /tmp/carrier-wg.log; fail "WireGuard did not use the selected router interface"; }
[ "$(carrier_packets veth-w 51820)" -eq "$wan_udp" ] || fail "WireGuard used WAN with its router interface active"
ip link del kp-carrier
if carrier_request; then
    fail "VLESS still connected with its router interface removed"
fi
[ "$(carrier_packets veth-w 8443)" -eq "$wan_packets" ] ||
    fail "VLESS leaked to WAN after losing its router interface"
if carrier_wg_request; then
    fail "WireGuard still connected with its router interface removed"
fi
[ "$(carrier_packets veth-w 51820)" -eq "$wan_udp" ] ||
    fail "WireGuard leaked to WAN after losing its router interface"
kill -TERM "$KPID"
wait "$KPID"
iptables -t mangle -D POSTROUTING -o veth-w -d 198.51.100.2 -p tcp --dport 8443
kill -TERM "$CWGPID"
wait "$CWGPID"
ip -n wan route del default via 198.51.100.1 dev eth0
iptables -t mangle -D POSTROUTING -o veth-w -d 198.51.100.2 -p udp --dport 51820
iptables -t mangle -D POSTROUTING -o kp-carrier -d 198.51.100.2 -p udp --dport 51820
ip route del 198.51.100.2/32 dev veth-w
echo "$router_rpf" >/proc/sys/net/ipv4/conf/all/rp_filter
ip netns exec wan sh -c 'echo "$1" >/proc/sys/net/ipv4/conf/all/rp_filter' sh "$wan_rpf"
ok "router interface carrier transports VLESS and WireGuard and does not fall back to WAN"

sh /work/test/netns/fake-ip.sh "$SS"

# The Off test already gave IPv4 a return route; add one for the IPv6 guard probe.
ip addr add 2001:db8:1::1/64 dev br0 nodad
ip addr add 2001:db8:2::1/64 dev veth-w nodad
ip -n client addr add 2001:db8:1::2/64 dev eth0 nodad
ip -n wan addr add 2001:db8:2::2/64 dev eth0 nodad
ip -n client -6 route add default via 2001:db8:1::1
ip -n wan -6 route add default via 2001:db8:2::1
echo 1 >/proc/sys/net/ipv6/conf/all/forwarding
PYTHONPATH=/work/test/install python3 -B -m unittest test_update_guard
PYTHONPATH=/work/test/install python3 -B /work/test/netns/update_guard.py
ok "release replacement and rollback protect IPv4 and IPv6 forwarding"

echo "PASS"
