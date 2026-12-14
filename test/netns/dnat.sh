#!/bin/sh
# Run inside an isolated router namespace; the outer container owns cleanup.
set -eu
backend=$1
work=$(mktemp -d)
fail() { echo "FAIL ($backend: $*)" >&2; cat "$work/keenproxy.log" >&2; exit 1; }
: >"$work/keenproxy.log"
echo 1 >/proc/sys/net/ipv4/ip_forward
if [ -e /proc/sys/net/bridge/bridge-nf-call-iptables ]; then
	echo 0 >/proc/sys/net/bridge/bridge-nf-call-iptables
fi
ip link set lo up
ip link add br-dnat type bridge
ip addr add 192.168.77.1/24 dev br-dnat
ip link set br-dnat up
for host in dnat-client dnat-server dnat-wan; do
	ip netns add "$host"
	ip link add "$host" type veth peer name eth0 netns "$host"
	case "$host" in
		dnat-client) addr=192.168.77.10; gw=192.168.77.1 ;;
		dnat-server) addr=192.168.77.20; gw=192.168.77.1 ;;
		dnat-wan) addr=198.51.100.2; gw=198.51.100.1 ;;
	esac
	if [ "$host" = dnat-wan ]; then
		ip addr add "$gw/24" dev "$host"
	else
		ip link set "$host" master br-dnat
	fi
	ip link set "$host" up
	ip -n "$host" addr add "$addr/24" dev eth0
	ip -n "$host" link set eth0 up
	ip -n "$host" route add default via "$gw"
done
ip route add default via 198.51.100.2 dev dnat-wan

# The peer IP in the response distinguishes native forwarding from the proxy.
cat >"$work/echo.py" <<'PY'
import selectors
import socket
import sys

selector = selectors.DefaultSelector()
for addr in sys.argv[1:]:
    for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
        for port in (443, 5201, 5203):
            sock = socket.socket(socket.AF_INET, kind)
            sock.bind((addr, port))
            if kind == socket.SOCK_STREAM:
                sock.listen()
            selector.register(sock, selectors.EVENT_READ)
print("ready", flush=True)
while True:
    for key, _ in selector.select():
        sock = key.fileobj
        if sock.type == socket.SOCK_DGRAM:
            data, peer = sock.recvfrom(1024)
            sock.sendto(data + b" " + peer[0].encode(), peer)
        else:
            conn, peer = sock.accept()
            with conn:
                conn.sendall(peer[0].encode())
PY
ip netns exec dnat-server python3 "$work/echo.py" 192.168.77.20 >"$work/server.log" &
server=$!
if [ "$backend" = native ]; then
	private_wan=10.77.0.2
	ip -n dnat-wan link set lo up
	ip -n dnat-wan addr add "$private_wan/32" dev lo
	ip route add "$private_wan/32" via 198.51.100.2
fi
ip -n dnat-wan addr add 198.51.100.4/24 dev eth0
ip netns exec dnat-wan python3 "$work/echo.py" 198.51.100.2 198.51.100.4 ${private_wan:+"$private_wan"} >"$work/wan.log" &
wan=$!
trap 'kill ${daemon:+"$daemon"} ${router_echo:+"$router_echo"} ${dns_server:+"$dns_server"} "$server" "$wan" 2>/dev/null || true; wait' EXIT

probe() {
	ip netns exec "$1" python3 - "$2" "$3" "$4" "$5" "$6" <<'PY' || fail "probe: $*"
import socket
import sys

kind, addr, port, source, expected = sys.argv[1:]
source_addr, source_port = source.split(":")
with socket.socket(socket.AF_INET, socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM) as sock:
    sock.settimeout(2)
    sock.bind((source_addr, int(source_port)))
    try:
        sock.connect((addr, int(port)))
        if kind == "udp":
            sock.send(b"nat")
        response = sock.recv(1024).decode()
    except (ConnectionRefusedError, TimeoutError):
        response = "no reply"
    assert response == expected, (sys.argv[1:], response)
PY
}

# 443 is occupied by the WAN echo server, so originate the reply-direction
# probe from a second address without a listener on that port.
ip -n dnat-wan addr add 198.51.100.3/24 dev eth0
ip -n dnat-client addr add 192.168.77.12/24 dev eth0
# The router SNATs only port 5203 to a secondary WAN address. A proxied
# connection would use the primary address, while a missed SNAT leaves the LAN IP.
ip addr add 198.51.100.5/24 dev dnat-wan
assert_native_bypass() {
	probe dnat-client tcp 198.51.100.2 5201 192.168.77.12:0 '192.168.77.12'
	probe dnat-client udp 198.51.100.2 5201 192.168.77.12:0 'nat 192.168.77.12'
	probe dnat-client tcp 198.51.100.2 5203 192.168.77.12:0 '198.51.100.5'
	probe dnat-client udp 198.51.100.2 5203 192.168.77.12:0 'nat 198.51.100.5'
	echo "ok   $backend/${mode:-tproxy}: native bypass preserves outbound TCP and UDP SNAT"
	probe dnat-client udp 198.51.100.2 443 192.168.77.12:0 'no reply'
	probe dnat-client tcp 198.51.100.4 5201 192.168.77.12:0 '198.51.100.1'
	if [ "${mode:-tproxy}" = tproxy ]; then
		probe dnat-client udp 198.51.100.4 5201 192.168.77.12:0 'nat 198.51.100.1'
	fi
}
if [ "$backend" = native ]; then
	. /work/test/netns/nftables.sh
	exit
fi

ipt=/usr/sbin/iptables-$backend
restore=/usr/sbin/iptables-$backend-restore
for proto in tcp udp; do
	"$ipt" -t nat -A POSTROUTING -o dnat-wan -s 192.168.77.12 -d 198.51.100.2 -p "$proto" --dport 5203 -j SNAT --to-source 198.51.100.5
done
for port in 443 5201; do
	for proto in tcp udp; do
		"$ipt" -t nat -A PREROUTING -d 198.51.100.1 -p "$proto" --dport "$port" -j DNAT --to-destination 192.168.77.20
		"$ipt" -t nat -A POSTROUTING -s 192.168.77.0/24 -d 192.168.77.20 -p "$proto" --dport "$port" -j SNAT --to-source 192.168.77.1
	done
done

for mode in tproxy redirect; do
	cat >"$work/config.yaml" <<YAML
lan: {interface: br-dnat}
intercept: {mode: $mode}
interception_bypass:
  - {name: Native, enabled: true, interface: br-dnat, sources: [192.168.77.12], destinations: [198.51.100.2], protocols: [tcp, udp]}
networks:
  - {name: LAN, cidr: 192.168.77.0/24, mode: split}
YAML
	/work/keenproxy -config "$work/config.yaml" -rule-sets "$work/rules" -watch 1s \
		-iptables "$ipt" -iptables-restore "$restore" >"$work/keenproxy.log" 2>&1 &
	daemon=$!
	for attempt in $(seq 1 50); do
		if "$ipt" -t filter -C FORWARD -j KEENPROXY_QUIC 2>/dev/null &&
			{ [ "$mode" = redirect ] || "$ipt" -t mangle -C PREROUTING -j KEENPROXY_UDP 2>/dev/null; } &&
			grep -qx ready "$work/server.log" && grep -qx ready "$work/wan.log"; then
			break
		fi
		kill -0 "$daemon" && [ "$attempt" -lt 50 ] || fail "startup: $mode"
		sleep 0.1
	done
	assert_native_bypass
	probe dnat-client tcp 198.51.100.2 5201 :0 '198.51.100.1'
	probe dnat-client tcp 198.51.100.1 5201 :0 '192.168.77.1'
	probe dnat-client udp 198.51.100.1 5201 :0 'nat 192.168.77.1'
	# Source port 443 exercises the post-NAT QUIC exception on the reply too.
	probe dnat-client udp 198.51.100.1 443 :443 'nat 192.168.77.1'
	probe dnat-wan udp 198.51.100.1 5201 198.51.100.3:0 'nat 198.51.100.3'
	probe dnat-wan udp 198.51.100.1 5201 198.51.100.3:443 'nat 198.51.100.3'
	# The same WAN UDP listener must be reachable when only QUIC rejection is skipped.
	"$ipt" -I FORWARD 1 -d 198.51.100.2 -p udp --dport 443 -j ACCEPT
	probe dnat-client udp 198.51.100.2 443 :0 'nat 192.168.77.10'
	"$ipt" -D FORWARD -d 198.51.100.2 -p udp --dport 443 -j ACCEPT
	probe dnat-client udp 198.51.100.2 443 :0 'no reply'
	"$ipt" -A FORWARD -d 192.168.77.20 -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable
	probe dnat-client udp 198.51.100.1 443 :0 'no reply'
	"$ipt" -D FORWARD -d 192.168.77.20 -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable
	if [ "$mode" = tproxy ]; then
		probe dnat-client udp 198.51.100.2 5201 :0 'nat 198.51.100.1'
	fi
	kill "$daemon"
	wait "$daemon"
	unset daemon
	echo "ok   $backend/$mode: hairpin TCP and UDP, WAN DNAT replies, ordinary QUIC reject"
done
