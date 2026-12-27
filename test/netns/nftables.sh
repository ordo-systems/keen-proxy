# Sourced by dnat.sh in the disposable router namespace, with the same peers.
cat >"$work/fw4.nft" <<'NFT'
table inet fw4 {
	chain prerouting {
		type filter hook prerouting priority mangle; policy accept;
		iifname "br-dnat" ip daddr 198.51.100.2 udp dport 5201 meta mark set 0x10000
	}
	chain dstnat {
		type nat hook prerouting priority dstnat; policy accept;
		ip daddr 198.51.100.1 tcp dport { 443, 5201 } dnat ip to 192.168.77.20
		ip daddr 198.51.100.1 udp dport { 443, 5201 } dnat ip to 192.168.77.20
	}
	chain input {
		type filter hook input priority filter; policy accept;
		iifname "br-dnat" ip daddr 198.51.100.2 udp dport 5201 meta mark & 0x10000 == 0 drop
	}
	chain forward {
		type filter hook forward priority filter; policy accept;
		ip saddr 192.168.77.11 ip daddr 192.168.77.20 udp dport 443 reject
		ct status dnat accept
	}
	chain srcnat {
		type nat hook postrouting priority srcnat; policy accept;
		oifname "dnat-wan" ip saddr 192.168.77.12 ip daddr 198.51.100.2 meta l4proto { tcp, udp } th dport 5203 snat ip to 198.51.100.5
		ip saddr 192.168.77.0/24 ip daddr 192.168.77.20 ct status dnat snat ip to 192.168.77.1
	}
}
NFT
nft -f "$work/fw4.nft"
nft -f - <<'NFT'
table inet integration_other {
	chain output {
		type filter hook output priority filter; policy accept;
		oifname "lo" accept comment "unrelated package"
	}
}
NFT
nft -j -a list table inet integration_other >"$work/unrelated.before"
ip -4 route add local default dev lo table 122
ip -4 rule add priority 10200 fwmark 0x20000/0x20000 table 122

# Return routes let the echo server distinguish interception from forwarding:
# it sees the router source through KeenProxy, the LAN source otherwise.
ip -n dnat-wan route add 192.168.77.0/24 via 198.51.100.1
ip -n dnat-client addr add 192.168.77.11/24 dev eth0
ip addr add 198.51.100.10/24 dev dnat-wan
python3 "$work/echo.py" 198.51.100.10 >"$work/router.log" &
router_echo=$!
ip netns exec dnat-wan dnsmasq -k --no-resolv --no-hosts --bind-interfaces \
	--listen-address=198.51.100.2 --address=/fixture.test/198.51.100.99 >"$work/dns.log" 2>&1 &
dns_server=$!

cat >"$work/config.yaml" <<YAML
lan: {interface: br-dnat}
firewall: {backend: nftables}
intercept: {mode: tproxy, fwmark: 16384, route_table: 121}
interception_bypass:
  - {name: Native, enabled: true, interface: br-dnat, sources: [192.168.77.12], destinations: [198.51.100.2], protocols: [tcp, udp]}
api: {listen: '127.0.0.1:8086', token_file: '$work/token'}
dns: {listen: '0.0.0.0:5354', upstreams: ['udp://198.51.100.2:53'], bypass_sources: ['192.168.77.11']}
networks:
  - {name: LAN, cidr: 192.168.77.0/24, mode: split}
clients:
  - {name: Excluded, mac: '02:00:00:00:77:11', ip: 192.168.77.11, mode: off}
groups:
  - {name: Blocked DNS, target: block, entries: [blocked.fixture.test]}
YAML

dns_probe() {
	answer=$(ip netns exec dnat-client dig "$1" -b "$2" +short +time=1 +tries=1 @198.51.100.2 "$3" A) &&
		[ "$answer" = "$4" ]
}
for attempt in $(seq 1 50); do
	if grep -qx ready "$work/server.log" && grep -qx ready "$work/wan.log" &&
		grep -qx ready "$work/router.log" &&
		dns_probe +notcp 192.168.77.11 blocked.fixture.test 198.51.100.99; then
		break
	fi
	[ "$attempt" -lt 50 ] || fail "peer fixtures did not start"
	sleep 0.1
done
probe dnat-client tcp 198.51.100.2 5201 :0 '192.168.77.10'
probe dnat-client udp 198.51.100.2 5201 :0 'nat 192.168.77.10'
echo 'ok   native fixture: direct TCP/UDP and DNS controls before startup'

nft -j -a list ruleset >"$work/dry.before"
/work/keenproxy -config "$work/config.yaml" -rule-sets "$work/rules" -dry-run >"$work/dry-run"
grep -q 'create table ip keenproxy' "$work/dry-run" && grep -q 'hook prerouting priority' "$work/dry-run" ||
	fail "dry-run omitted native hooks"
/work/keenproxy -config "$work/config.yaml" -rule-sets "$work/rules" -check-nft
nft -j -a list ruleset >"$work/dry.after"
cmp "$work/dry.before" "$work/dry.after" || fail "dry-run or preflight changed kernel rules"
nft delete table inet fw4
if /work/keenproxy -config "$work/config.yaml" -rule-sets "$work/rules" -check-nft >"$work/no-fw4.log" 2>&1; then
	fail "preflight accepted a namespace without fw4"
fi
grep -q fw4 "$work/no-fw4.log" || fail "missing fw4 did not explain the preflight failure"
nft -f "$work/fw4.nft"

# Reject one live transaction in the real kernel, after nft -c has validated
# the unmodified candidate. The existing table makes exclusive create fail.
# Snapshot the owned table before returning to the daemon's rollback code.
export NFT_TEST_DIR="$work"
NFT_REAL=$(command -v nft)
export NFT_REAL
mkdir "$work/bin"
cat >"$work/bin/nft" <<'SH'
#!/bin/sh
set -eu
if [ -f "$NFT_TEST_DIR/reject-next" ]; then
	case "$*" in
	'-c -f -')
		cat >"$NFT_TEST_DIR/checked.nft"
		exec "$NFT_REAL" "$@" <"$NFT_TEST_DIR/checked.nft"
		;;
	'-f -')
		cat >"$NFT_TEST_DIR/rejected.nft"
		# A route change first removes the old hooks in a separate batch.
		# Inject failure only into the replacement, not into that removal.
		if ! grep -q '^create table ip keenproxy ' "$NFT_TEST_DIR/rejected.nft"; then
			exec "$NFT_REAL" "$@" <"$NFT_TEST_DIR/rejected.nft"
		fi
		scenario=$(cat "$NFT_TEST_DIR/reject-next")
		rm "$NFT_TEST_DIR/reject-next"
		cmp "$NFT_TEST_DIR/checked.nft" "$NFT_TEST_DIR/rejected.nft"
		printf '\ncreate table inet integration_other\n' >>"$NFT_TEST_DIR/rejected.nft"
		rc=0
		"$NFT_REAL" "$@" <"$NFT_TEST_DIR/rejected.nft" 2>"$NFT_TEST_DIR/rejected.err" || rc=$?
		case "$scenario" in
		firewall-only) "$NFT_REAL" -j -a list table ip keenproxy >"$NFT_TEST_DIR/rejected.snapshot" ;;
		mark-change) "$NFT_REAL" -j list tables >"$NFT_TEST_DIR/rejected.snapshot" ;;
		*) exit 1 ;;
		esac
		cat "$NFT_TEST_DIR/rejected.err" >&2
		exit "$rc"
		;;
	esac
fi
exec "$NFT_REAL" "$@"
SH
chmod +x "$work/bin/nft"

start_native() {
	PATH="$work/bin:$PATH" KEENPROXY_FW4_EVENTS=1 /work/keenproxy \
		-config "$work/config.yaml" -rule-sets "$work/rules" -watch 10m >>"$work/keenproxy.log" 2>&1 &
	daemon=$!
}
api() {
	endpoint=$1
	shift
	curl --noproxy '*' -fsS -m 15 -H "Authorization: Bearer $(cat "$work/token")" \
		"$@" "http://127.0.0.1:8086/api/$endpoint"
}
status_active() {
	api firewall/status >"$work/status.json" &&
		python3 - "$work/status.json" <<'PY'
import json
import sys

with open(sys.argv[1]) as f:
    status = json.load(f)
assert status["backend"] == "nftables" and status["state"] == "active", status
assert status["process_running"] is True and status["table_present"] is True, status
assert status["generation"] and status["last_reconcile"] and not status["last_error"], status
assert int(str(status["tproxy_mark"]), 0) == 16384, status
assert status["tproxy_route"] is True, status
assert status["hooks"] == dict.fromkeys(("dns", "tcp_redirect", "udp_tproxy", "quic_guard"), True), status
PY
}
wait_active() {
	for attempt in $(seq 1 50); do
		if [ -s "$work/token" ] && status_active 2>"$work/status.err"; then return; fi
		kill -0 "$daemon" && [ "$attempt" -lt 50 ] || {
			cat "$work/status.err" >&2
			fail "firewall did not become active: $*"
		}
		sleep 0.1
	done
}
route_mark() {
	ip -4 route get 198.51.100.2 from 192.168.77.10 iif br-dnat mark "$1"
}
assert_interception() {
	assert_native_bypass
	probe dnat-client tcp 198.51.100.2 5201 :0 '198.51.100.1'
	probe dnat-client udp 198.51.100.2 5201 :0 'nat 198.51.100.1'
}
assert_shared_source_tcp() (
	ip netns exec dnat-wan python3 - >"$work/shared-tcp.log" <<'PY' &
from contextlib import ExitStack
import socket

with ExitStack() as stack:
    listeners = [stack.enter_context(socket.socket()) for _ in range(2)]
    for listener, addr in zip(listeners, ("198.51.100.2", "198.51.100.3")):
        listener.bind((addr, 5202))
        listener.listen()
        listener.settimeout(10)
    print("ready", flush=True)

    # Keep both connections open and withhold replies until both requests arrive.
    replies = []
    for listener, expected in zip(listeners, (b"native-first\n", b"native-second\n")):
        conn, peer = listener.accept()
        stack.enter_context(conn)
        conn.settimeout(5)
        with conn.makefile("rb") as request:
            data = request.readline(64)
        assert data == expected, (listener.getsockname(), data)
        replies.append((conn, peer[0].encode() + b" " + data))
    for conn, reply in replies:
        conn.sendall(reply)
PY
	peer=$!
	trap 'kill "$peer" 2>/dev/null || :; wait "$peer" || :' EXIT
	for attempt in $(seq 1 50); do
		if grep -qx ready "$work/shared-tcp.log"; then break; fi
		kill -0 "$peer" && [ "$attempt" -lt 50 ] || fail "shared-source TCP peer did not start"
		sleep 0.1
	done
	ip netns exec dnat-client python3 - "$$" <<'PY' || fail "native same-source TCP REDIRECT"
import socket
import subprocess
import sys
import time

source = "192.168.77.10"
with socket.socket() as first, socket.socket() as second:
    for sock in (first, second):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.settimeout(5)
    first.bind((source, 0))
    second.bind(first.getsockname())
    first.connect(("198.51.100.2", 5202))
    second.connect(("198.51.100.3", 5202))

    # Inspect the router's two live sockets for the exact shared client tuple.
    client = f"{source}:{first.getsockname()[1]}"
    command = ["nsenter", "-t", sys.argv[1], "-n", "ss", "-Htn", "state", "established",
               "src", "192.168.77.1", "and", "dst", client]
    for _ in range(20):
        rows = subprocess.check_output(command, text=True, timeout=2).splitlines()
        if len(rows) >= 2:
            break
        time.sleep(0.05)
    ports = {int(row.split()[-2].rsplit(":", 1)[1]) for row in rows}
    assert len(rows) == len(ports) == 2 and all(7901 <= port <= 7932 for port in ports), rows
    print("     native translated TCP destination ports:", *sorted(ports))

    requests = ((first, b"native-first\n"), (second, b"native-second\n"))
    for sock, request in requests:
        sock.sendall(request)
    for sock, request in requests:
        with sock.makefile("rb") as response:
            reply = response.readline(64)
        assert reply == b"198.51.100.1 " + request, (sock.getpeername(), reply)
PY
	wait "$peer" || fail "shared-source TCP peer did not serve both flows"
	trap - EXIT
	echo 'ok   native nftables: concurrent TCP flows share a client IP and port but reach distinct destinations'
)
assert_hairpin() {
	probe dnat-client tcp 198.51.100.1 5201 :0 '192.168.77.1'
	probe dnat-client udp 198.51.100.1 5201 :0 'nat 192.168.77.1'
	probe dnat-client udp 198.51.100.1 443 :0 'nat 192.168.77.1'
}
assert_clean_stop() {
	nft -j -a list table inet fw4 >"$work/fw4.before"
	kill "$daemon"
	wait "$daemon"
	unset daemon
	if nft list table ip keenproxy >/dev/null 2>&1; then fail "stop left the owned IPv4 table"; fi
	nft -j -a list table inet fw4 >"$work/fw4.after"
	nft -j -a list table inet integration_other >"$work/unrelated.after"
	cmp "$work/fw4.before" "$work/fw4.after" && cmp "$work/unrelated.before" "$work/unrelated.after" ||
		fail "stop changed an unrelated table"
	route_mark 0x14000 | grep -q 'dev dnat-wan' || fail "stop left the owned policy route"
	route_mark 0x20000 | grep -q '^local ' || fail "stop removed an unrelated policy route"
	probe dnat-client tcp 198.51.100.2 5201 :0 '192.168.77.10'
	probe dnat-client udp 198.51.100.2 5201 :0 'nat 192.168.77.10'
	assert_hairpin
}

start_native
wait_active startup
/work/keenproxy -config "$work/config.yaml" -rule-sets "$work/rules" -verify-nft
route_mark 0x14000 | grep -q '^local ' || fail "configured policy mark did not route locally"
route_mark 0x10000 | grep -q 'dev dnat-wan' || fail "unrelated mark unexpectedly routes locally"
# This firmware mark contains 0x4000; only the ingress scope keeps it out of table 121.
# It also contains 0x20000, so lift the unrelated local lookup during the probe.
ip -4 rule del priority 10200 fwmark 0x20000/0x20000 table 122
firmware_route=$(ip -4 route get 198.51.100.2 mark 0x0ffffaaa)
ip -4 rule add priority 10200 fwmark 0x20000/0x20000 table 122
printf '%s\n' "$firmware_route" | grep -q '^198\.51\.100\.2 .*dev dnat-wan' ||
	fail "router-originated firmware mark did not route through WAN: $firmware_route"
assert_interception
assert_shared_source_tcp
for transport in +notcp +tcp; do
	dns_probe "$transport" 192.168.77.10 blocked.fixture.test 0.0.0.0 ||
		fail "selected client DNS interception: $transport"
	dns_probe "$transport" 192.168.77.11 blocked.fixture.test 198.51.100.99 ||
		fail "protected client DNS bypass: $transport"
done
probe dnat-client tcp 198.51.100.2 5201 192.168.77.11:0 '192.168.77.11'
probe dnat-client udp 198.51.100.2 5201 192.168.77.11:0 'nat 192.168.77.11'
probe dnat-client udp 198.51.100.2 443 192.168.77.11:0 'nat 192.168.77.11'
probe dnat-client udp 198.51.100.2 443 :0 'no reply'
probe dnat-client tcp 198.51.100.10 5201 :0 '192.168.77.10'
probe dnat-client udp 198.51.100.10 5201 :0 'nat 192.168.77.10'
probe dnat-client tcp 10.77.0.2 5201 :0 '192.168.77.10'
probe dnat-client udp 10.77.0.2 5201 :0 'nat 192.168.77.10'
assert_hairpin
probe dnat-client udp 198.51.100.1 443 :443 'nat 192.168.77.1'
# KeenProxy's DNAT exception must leave firewall4's forwarding policy in force.
probe dnat-client udp 198.51.100.1 443 192.168.77.11:0 'no reply'
probe dnat-wan udp 198.51.100.1 5201 198.51.100.3:443 'nat 198.51.100.3'
echo 'ok   native nftables: TCP, UDP, DNS bypass/interception, QUIC, local WAN address, DNAT and hairpin'

reject_apply() {
	scenario=$1
	api config >"$work/previous.json"
	python3 - "$work/previous.json" "$scenario" >"$work/candidate.json" <<'PY'
import json
import sys

with open(sys.argv[1]) as f:
    config = json.load(f)
if sys.argv[2] == "firewall-only":
    config["dns"]["bypass_sources"].append("192.168.77.10")
    config["interception_bypass"][0]["destinations"] = ["198.51.100.4"]
else:
    config["intercept"]["fwmark"] = 32768
json.dump(config, sys.stdout)
PY
	rm -f "$work/checked.nft" "$work/rejected.err" "$work/rejected.snapshot"
	printf '%s\n' "$scenario" >"$work/reject-next"
	if api config -X PUT -H 'Content-Type: application/json' --data-binary "@$work/candidate.json"; then
		fail "$scenario: Apply accepted the rejected nft transaction"
	fi
	grep -q 'File exists' "$work/rejected.err" || fail "$scenario: test did not hit the kernel transaction failure"
	cmp "$work/config.before" "$work/config.yaml" || fail "$scenario: failed Apply changed the saved configuration"
	wait_active "$scenario rollback"
	route_mark 0x14000 | grep -q '^local ' || fail "$scenario: rollback lost the working policy route"
	assert_interception
}

nft -j -a list table ip keenproxy >"$work/apply.before"
cp "$work/config.yaml" "$work/config.before"
reject_apply firewall-only
cmp "$work/apply.before" "$work/rejected.snapshot" || fail "failed transaction changed the previous table"
dns_probe +notcp 192.168.77.10 blocked.fixture.test 0.0.0.0 || fail "rollback left the candidate DNS bypass"
echo 'ok   native nftables: rejected firewall-only transaction preserves the previous table and handles'

reject_apply mark-change
python3 - "$work/rejected.snapshot" <<'PY'
import json
import sys

with open(sys.argv[1]) as f:
    tables = [entry["table"] for entry in json.load(f)["nftables"] if "table" in entry]
assert not any(t["family"] == "ip" and t["name"] == "keenproxy" for t in tables), tables
PY
route_mark 0x18000 | grep -q 'dev dnat-wan' || fail "rollback left the candidate policy route"
rules=$(ip -4 rule show)
if printf '%s\n' "$rules" | grep -Eq 'fwmark 0x8000([/[:space:]]|$)'; then
	fail "rollback left the candidate policy rule"
fi
/work/keenproxy -config "$work/config.yaml" -rule-sets "$work/rules" -verify-nft
echo 'ok   native nftables: rejected mark change restores previous interception, policy route and config'

# A read-only probe must report a missing route without fixing it itself.
ip -4 route del local default dev lo table 121
api firewall/status >"$work/no-route.json"
python3 - "$work/no-route.json" <<'PY'
import json
import sys

with open(sys.argv[1]) as f:
    status = json.load(f)
assert status["process_running"] is True and status["table_present"] is True, status
assert status["state"] == "incomplete" and status["tproxy_route"] is False, status
PY
route_mark 0x14000 | grep -q 'dev dnat-wan' || fail "status changed the missing policy route"
nft add chain inet fw4 route_recovery_probe
wait_active "policy route recovery after fw4 event"
route_mark 0x14000 | grep -q '^local ' || fail "fw4 event did not restore the policy route"
assert_interception
echo 'ok   native nftables: read-only degraded status and event-driven policy route recovery'

# Both managed objects still exist, but an earlier lookup wins for marked UDP.
ip -4 route add default dev dnat-wan table 123
for sense in direct inverted; do
	case "$sense" in
	direct) ip -4 rule add priority 10000 fwmark 0x4000/0x4000 table 123 ;;
	inverted) ip -4 rule add priority 10000 not fwmark 0x2000/0x6000 table 123 ;;
	esac
	route_mark 0x14000 | grep -q 'dev dnat-wan' || fail "$sense earlier lookup did not shadow TPROXY"
	if /work/keenproxy -config "$work/config.yaml" -rule-sets "$work/rules" -check-nft >"$work/shadow-check.log" 2>&1; then
		fail "preflight accepted the $sense shadowing policy rule"
	fi
	grep -q 'shadows TPROXY mark' "$work/shadow-check.log" || fail "$sense preflight did not report policy shadowing"
	api firewall/status >"$work/shadow.json"
	python3 - "$work/shadow.json" <<'PY'
import json
import sys

with open(sys.argv[1]) as f:
    status = json.load(f)
assert status["backend"] == "nftables" and status["process_running"] is True, status
assert status["table_present"] is True and status["hooks"]["udp_tproxy"] is True, status
assert status["state"] in ("unknown", "incomplete"), status
assert status["tproxy_route"] is None or status["tproxy_route"] is False, status
PY
	case "$sense" in
	direct) ip -4 rule del priority 10000 fwmark 0x4000/0x4000 table 123 ;;
	inverted) ip -4 rule del priority 10000 not fwmark 0x2000/0x6000 table 123 ;;
	esac
done
ip -4 route del default dev dnat-wan table 123
wait_active "removal of shadowing lookup"
route_mark 0x14000 | grep -q '^local ' || fail "TPROXY did not resume after removing earlier lookup"
echo 'ok   native nftables: status and preflight detect direct and inverted policy shadowing'

# The 10-minute watchdog cannot account for this repair: only an fw4 event
# wakes it. Simulate loss of the managed table and multiple fw4 restarts.
nft delete table ip keenproxy
probe dnat-client tcp 198.51.100.2 5201 :0 '192.168.77.10'
for cycle in 1 2 3; do
	nft delete table inet fw4
	nft -f "$work/fw4.nft"
	wait_active "fw4 restart $cycle"
	nft -j list table ip keenproxy >"$work/hooks.json"
	python3 - "$work/hooks.json" <<'PY'
import json
import sys

with open(sys.argv[1]) as f:
    chains = [entry["chain"] for entry in json.load(f)["nftables"] if "chain" in entry]
hooks = {(c["name"], c["hook"], c["prio"]) for c in chains if "hook" in c}
assert hooks == {("dns", "prerouting", -99), ("tcp_redirect", "prerouting", -98),
                 ("udp_tproxy", "prerouting", -97), ("quic_guard", "forward", -5)}, hooks
PY
	assert_interception
	assert_hairpin
done
assert_clean_stop
# An unclean stop of v1.2.2 leaves its unscoped rule and local default route
# behind. Preflight only inspects them; startup replaces the rule and borrows the route.
policy_state() {
	ip -4 rule show
	ip -4 route show table 121
}
ip -4 route add local default dev lo table 121
ip -4 rule add priority 10100 fwmark 0x4000/0x4000 table 121
policy_state >"$work/policy.before"
/work/keenproxy -config "$work/config.yaml" -rule-sets "$work/rules" -check-nft ||
	fail "preflight rejected the policy routing of an older release"
policy_state >"$work/policy.after"
cmp "$work/policy.before" "$work/policy.after" || fail "preflight changed the policy routing of an older release"
start_native
wait_active restart
rules=$(ip -4 rule show priority 10100)
[ "$(printf '%s\n' "$rules" | grep -c .)" = 1 ] && printf '%s\n' "$rules" | grep -q ' iif br-dnat ' ||
	fail "startup did not replace the unscoped policy rule: $rules"
ip -4 route show table 121 | grep -q '^local default dev lo ' || fail "startup lost the existing local route"
assert_interception
assert_clean_stop
[ -z "$(ip -4 rule show priority 10100)" ] || fail "stop left a policy rule"
ip -4 route show table 121 | grep -q '^local default dev lo ' || fail "stop removed the borrowed local route"
ip -4 route del local default dev lo table 121
echo 'ok   native nftables: policy routing left by v1.2.2 is migrated to scoped rules'

# The name alone is not ownership.
nft -f - <<'NFT'
table ip keenproxy {
	comment "owned by another service"
	chain admin { ip daddr 192.168.77.1 accept; }
}
NFT
nft -j -a list table ip keenproxy >"$work/foreign.before"
if /work/keenproxy -config "$work/config.yaml" -rule-sets "$work/rules" -check-nft >"$work/foreign.log" 2>&1; then
	fail "preflight accepted an unowned same-name table"
fi
nft -j -a list table ip keenproxy >"$work/foreign.after"
cmp "$work/foreign.before" "$work/foreign.after" || fail "preflight changed an unowned same-name table"
echo 'ok   native nftables: fw4 event recovery, repeated reload, restart and ownership-safe stop'
