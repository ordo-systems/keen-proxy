#!/bin/sh
# Run in the disposable integration-adguard or integration-entware container.
set -eu
umask 077
work=$(mktemp -d)
iptables=/usr/sbin/iptables-legacy
upstream=https://adguard.test:8443/dns-query
rule='||policy.test^$client=192.168.77.10'
answer=203.0.113.9
egress_ip=198.51.100.1
remote_ip=203.0.113.53
platform=${1:-linux}
case "$platform" in
	linux) ;;
	entware) iptables=/opt/sbin/iptables ;;
	*) echo "Unknown AdGuard fixture platform: $platform" >&2; exit 2 ;;
esac
service_script=/opt/etc/init.d/S99keenproxy

fail() { echo "FAIL: $*" >&2; exit 1; }
show_logs_on_failure() {
	if [ "$?" -ne 0 ]; then
		for log in "$work"/*.log; do
			[ -f "$log" ] || continue
			echo "--- $log" >&2
			tail -n 40 "$log" >&2
		done
	fi
}
trap show_logs_on_failure EXIT

wait_for() {
	service=$1 service_pid=$2
	shift 2
	for attempt in $(seq 1 50); do
		"$@" >/dev/null 2>&1 && return 0
		kill -0 "$service_pid" 2>/dev/null || fail "$service exited"
		sleep 0.2
	done
	fail "$service did not become ready"
}

# Use routed IPv4 hooks even if the kernel enables bridge netfilter by default.
if [ -e /proc/sys/net/bridge/bridge-nf-call-iptables ]; then
	echo 0 >/proc/sys/net/bridge/bridge-nf-call-iptables
fi
ip link add br0 type bridge
ip addr add 192.168.77.1/24 dev br0
ip link set br0 up
for client in 10 11; do
	ip netns add "client-$client"
	ip link add "veth-$client" type veth peer name eth0 netns "client-$client"
	ip link set "veth-$client" master br0 up
	ip -n "client-$client" addr add "192.168.77.$client/24" dev eth0
	ip -n "client-$client" link set eth0 up
	ip -n "client-$client" link set lo up
	# The router has no route to this resolver; only DNS interception can answer.
	ip -n "client-$client" route add 192.0.2.53/32 via 192.168.77.1
done

# Route the DoH address through a separate namespace, not through the LAN bridge.
ip netns add adguard
ip link add veth-agh type veth peer name eth0 netns adguard
ip addr add "$egress_ip/30" dev veth-agh
ip link set veth-agh up
ip -n adguard addr add 198.51.100.2/30 dev eth0
ip -n adguard link set eth0 up
ip -n adguard link set lo up
ip -n adguard addr add "$remote_ip/32" dev lo
ip route add "$remote_ip/32" via 198.51.100.2 dev veth-agh src "$egress_ip"

# Generate a throwaway CA and a hostname-only server certificate. Neither is
# installed on the host; the daemon receives the CA via its system trust lookup.
{
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
		-subj '/CN=KeenProxy AdGuard fixture CA' -addext 'basicConstraints=critical,CA:TRUE' \
		-keyout "$work/ca.key" -out "$work/ca.crt"
	openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
		-subj '/CN=adguard.test' -keyout "$work/adguard.key" -out "$work/adguard.csr"
	printf '%s\n' 'subjectAltName=DNS:adguard.test' 'extendedKeyUsage=serverAuth' >"$work/adguard.ext"
	openssl x509 -req -in "$work/adguard.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" \
		-CAcreateserial -days 1 -extfile "$work/adguard.ext" -out "$work/adguard.crt"
} >"$work/openssl.log" 2>&1
if [ "$platform" = entware ]; then
	# Only the service controller should select the Entware trust store.
	unset SSL_CERT_FILE
	mkdir -p /opt/etc/ssl/certs
	cp "$work/ca.crt" /opt/etc/ssl/certs/ca-certificates.crt
else
	export SSL_CERT_FILE="$work/ca.crt"
fi

# Keep the synthetic authority reachable as a fallback canary after AGH stops.
dnsmasq -k --conf-file=/dev/null --no-resolv --no-hosts --bind-interfaces \
	--listen-address="127.0.0.1,$egress_ip" --local-ttl=60 --address="/policy.test/$answer" \
	--log-queries --log-facility=- >"$work/dnsmasq.log" 2>&1 &

query_log() {
	curl -fsS --noproxy '*' --max-time 2 --cacert "$work/ca.crt" \
		--resolve "adguard.test:8443:$1" https://adguard.test:8443/control/querylog
}

# The query must reach the front via its port-53 redirect, not its port 5354.
expect_dns() {
	source_client=$1 wire_transport=$2 qname=$3 expected_status=$4 expected_answer=$5
	shift 5
	if [ "$wire_transport" = udp ]; then
		wire_transport=notcp
	fi
	reply=$(ip netns exec "client-$source_client" dig -r "+$wire_transport" \
		+time=6 +tries=1 +noall +comments +answer @192.0.2.53 "$qname" A "$@") ||
		fail "$qname from client-$source_client did not receive a DNS response: $reply"
	actual_answer=$(printf '%s\n' "$reply" | awk '$4 == "A" {print $5}')
	printf '%s\n' "$reply" | grep -Fq "status: $expected_status," &&
		[ "$actual_answer" = "$expected_answer" ] ||
		fail "$qname from client-$source_client expected $expected_status $expected_answer: $reply"
}

run_topology() {
	topology=$1 adguard_ip=$2 proxy_ip=$3
	shift 3
	adguard_dir="$work/adguard-$topology"
	mkdir "$adguard_dir"
	cat >"$adguard_dir/AdGuardHome.yaml" <<YAML
schema_version: 34
http: {address: "$adguard_ip:3000"}
users: []
dns:
  bind_hosts: ["$adguard_ip"]
  port: 5353
  upstream_dns: ["$proxy_ip:53"]
  bootstrap_dns: ["$proxy_ip:53"]
  trusted_proxies: ["$proxy_ip/32"]
  use_private_ptr_resolvers: false
  cache_enabled: false
  ratelimit: 0
tls:
  enabled: true
  server_name: adguard.test
  port_https: 8443
  port_dns_over_tls: 0
  port_dns_over_quic: 0
  certificate_path: "$work/adguard.crt"
  private_key_path: "$work/adguard.key"
querylog: {enabled: true, file_enabled: false}
filtering: {protection_enabled: true, filtering_enabled: true, blocking_mode: nxdomain}
filters: []
user_rules: ['$rule']
clients:
  runtime_sources: {whois: false, rdns: false}
YAML
	"$@" AdGuardHome --config "$adguard_dir/AdGuardHome.yaml" --work-dir "$adguard_dir" \
		--no-check-update >"$work/adguard-$topology.log" 2>&1 &
	adguard_pid=$!
	wait_for "AdGuard Home ($topology)" "$adguard_pid" query_log "$adguard_ip"

	for mode in off on; do
		cat >"$work/keenproxy.yaml" <<YAML
schema_version: 1
api: {listen: "127.0.0.1:8086", token_file: "$work/keenproxy.token"}
lan: {interface: br0}
intercept: {mode: redirect}
dns:
  listen: "0.0.0.0:5354"
  route: direct
  upstreams: ["$upstream"]
  bootstrap: {adguard.test: "$adguard_ip"}
  fallback: "127.0.0.1:53"
YAML
		if [ "$mode" = on ]; then
			printf '  client_ip_upstream: "%s"\n' "$upstream" >>"$work/keenproxy.yaml"
		fi
		if [ "$platform" = entware ]; then
			if [ "$mode" = off ]; then
				cp "$work/keenproxy.yaml" /opt/etc/keenproxy/config.yaml
				/opt/bin/sh "$service_script" start
				grep -Eq '^active [0-9]+$' /var/run/keenproxy/startup-state
				IFS= read -r token <"$work/keenproxy.token"
			else
				config_url=http://127.0.0.1:8086/api/config
				curl -fsS --max-time 10 -H "Authorization: Bearer $token" "$config_url" >"$work/current.json"
				python3 - "$work/current.json" "$upstream" >"$work/draft.json" <<'PY'
import json
import sys

with open(sys.argv[1]) as config:
    draft = json.load(config)
draft["dns"]["client_ip_upstream"] = sys.argv[2]
json.dump(draft, sys.stdout)
PY
				curl -fsS --max-time 15 -X PUT -H "Authorization: Bearer $token" \
					-H 'Content-Type: application/json' --data-binary @"$work/draft.json" \
					"$config_url" >"$work/applied.json"
			fi
			/opt/bin/sh "$service_script" status
		else
			/work/keenproxy -config "$work/keenproxy.yaml" -rule-sets "$work/rule-sets" \
				-iptables "$iptables" -iptables-restore /usr/sbin/iptables-legacy-restore \
				>"$work/keenproxy-$topology-$mode.log" 2>&1 &
			keenproxy_pid=$!
			wait_for "KeenProxy ($topology/$mode)" "$keenproxy_pid" "$iptables" -w -t nat -C PREROUTING -j KEENPROXY_DNS
		fi

		for transport in udp tcp; do
			q="$mode-$transport.policy.test"
			# Claim the other client's subnet; AGH must still see the socket source.
			expect_dns 11 "$transport" "$q" NOERROR "$answer" +subnet=192.168.77.10/32
			if [ "$mode" = on ]; then
				expect_dns 10 "$transport" "$q" NXDOMAIN '' +subnet=192.168.77.11/32
			else
				expect_dns 10 "$transport" "$q" NOERROR "$answer" +subnet=192.168.77.11/32
			fi
		done
		if [ "$mode" = off ] && [ "$platform" = linux ]; then
			kill "$keenproxy_pid"
			wait "$keenproxy_pid"
		fi
	done

	# Query-log rows are independent of the client-side DNS assertions above.
	query_log "$adguard_ip" >"$work/querylog.json"
	python3 - "$work/querylog.json" "$rule" "$proxy_ip" <<'PY'
import json
import sys
from collections import Counter

with open(sys.argv[1]) as log:
    entries = json.load(log)["data"]
actual = Counter(
    (row["question"]["name"], row["client"], row["client_proto"], row["status"], row.get("rule", ""))
    for row in entries
)
expected = Counter()
for transport in ("udp", "tcp"):
    expected[(f"off-{transport}.policy.test", sys.argv[3], "doh", "NOERROR", "")] = 2
    expected[(f"on-{transport}.policy.test", "192.168.77.11", "doh", "NOERROR", "")] = 1
    expected[(f"on-{transport}.policy.test", "192.168.77.10", "doh", "NXDOMAIN", sys.argv[2])] = 1
if actual != expected:
    sys.exit(f"Unexpected AdGuard Home query log:\nexpected: {expected}\nactual:   {actual}")
PY
	echo "ok   $topology: intercepted UDP and TCP reach AdGuard Home over TLS; its per-client rule and log distinguish the original IPs only when enabled"

	kill "$adguard_pid"
	wait "$adguard_pid"
	[ "$(dig -r +short +time=2 +tries=1 @127.0.0.1 canary.policy.test A)" = "$answer" ] ||
		fail 'the synthetic fallback resolver did not answer the control query'
	expect_dns 11 udp outage-udp.policy.test SERVFAIL ''
	expect_dns 11 tcp outage-tcp.policy.test SERVFAIL ''
	if grep -Fq -e outage-udp.policy.test -e outage-tcp.policy.test "$work/dnsmasq.log"; then
		fail 'the fallback resolver received a query after AdGuard Home stopped'
	fi
	echo "ok   $topology: DoH outage returns SERVFAIL over UDP and TCP without contacting the live fallback resolver"
	if [ "$platform" = entware ]; then
		/opt/bin/sh "$service_script" stop
	else
		kill "$keenproxy_pid"
		wait "$keenproxy_pid"
	fi
}

if [ "$platform" = entware ]; then
	run_topology entware "$remote_ip" "$egress_ip" ip netns exec adguard
else
	run_topology loopback 127.0.0.1 127.0.0.1
	run_topology remote "$remote_ip" "$egress_ip" ip netns exec adguard
fi
