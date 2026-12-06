#!/bin/sh
# Both native platform fixtures provide the same routed LAN/WAN topology.
# A source-bound outbound lets the WAN peer distinguish it from Direct.
set -eu
platform=$1
iptables=$2
iptables_restore=$3
echo_pid= daemon_pid=
cleanup() {
    rc=$?
    trap - EXIT
    if [ "$rc" -ne 0 ]; then cat /tmp/udp-probe-daemon.log /tmp/udp-probe-wan.log >&2 || :; fi
    for child in $daemon_pid $echo_pid; do
        kill "$child" 2>/dev/null || :
        wait "$child" || :
    done
    ip addr del 198.51.100.10/32 dev kp-wan || rc=1
    exit "$rc"
}
ip addr add 198.51.100.10/32 dev kp-wan
trap cleanup EXIT
cat >/tmp/udp-probe.yaml <<'YAML'
lan: {interface: kp-lan, wan: kp-wan}
dns: {listen: '192.0.2.1:5354', upstreams: ['udp://198.51.100.2:53']}
intercept: {mode: tproxy}
networks:
  - {name: LAN, cidr: 192.0.2.0/24, mode: split}
connections:
  - id: alternate-source
    type: singbox
    outbound: {type: direct, inet4_bind_address: 198.51.100.10}
groups:
  - {name: Ordinary UDP, target: alternate-source, udp_ports: ['3978']}
YAML
ip netns exec wan /work/udp-probe serve 198.51.100.2:3978 198.51.100.2:3979 >/tmp/udp-probe-wan.log 2>&1 &
echo_pid=$!
/work/keenproxy -config /tmp/udp-probe.yaml -rule-sets /tmp/udp-probe-rules \
    -iptables "$iptables" -iptables-restore "$iptables_restore" >/tmp/udp-probe-daemon.log 2>&1 &
daemon_pid=$!
ready() {
    grep -qx ready /tmp/udp-probe-wan.log &&
        "$iptables" -w -t mangle -C PREROUTING -j KEENPROXY_UDP
}
for attempt in $(seq 1 5); do
    ready && break
    kill -0 "$daemon_pid" "$echo_pid"
    sleep 1
done
ready
ip netns exec lan /work/udp-probe probe 198.51.100.2:3978 198.51.100.10
ip netns exec lan /work/udp-probe probe 198.51.100.2:3979 198.51.100.1
printf 'PASS: %s TPROXY routes ordinary UDP by port and leaves its neighbor on Direct\n' "$platform"
