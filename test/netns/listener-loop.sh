#!/bin/sh
# A direct connection to an interception listener must not be routed back to
# that listener. Run inside an isolated router namespace; the outer container
# owns cleanup. Both listener ports are also used as remote destinations to
# prove that ordinary intercepted traffic on the same ports still works.
set -eu
ipt=/usr/sbin/iptables-legacy
restore=/usr/sbin/iptables-legacy-restore
work=$(mktemp -d)
fail() { echo "FAIL: $*" >&2; cat "$work/keenproxy.log" >&2; exit 1; }
echo 1 >/proc/sys/net/ipv4/ip_forward
if [ -e /proc/sys/net/bridge/bridge-nf-call-iptables ]; then
	echo 0 >/proc/sys/net/bridge/bridge-nf-call-iptables
fi
ip link set lo up
ip link add br-loop type bridge
ip addr add 192.168.77.1/24 dev br-loop
ip link set br-loop up
ip netns add loop-client
ip link add loop-client type veth peer name eth0 netns loop-client
ip link set loop-client master br-loop up
ip -n loop-client addr add 192.168.77.10/24 dev eth0
ip -n loop-client link set eth0 up
ip -n loop-client route add default via 192.168.77.1
ip netns add loop-wan
ip link add loop-wan type veth peer name eth0 netns loop-wan
ip addr add 198.51.100.1/24 dev loop-wan
ip link set loop-wan up
ip -n loop-wan addr add 198.51.100.2/24 dev eth0
ip -n loop-wan link set eth0 up
# A default route lets the router's own Direct sends to multicast groups leave,
# so a multicast self-loop would be observable.
ip route add default via 198.51.100.2

# The WAN echo answers with the peer address on the listener ports themselves.
cat >"$work/echo.py" <<'PY'
import selectors
import socket

selector = selectors.DefaultSelector()
for kind, port in ((socket.SOCK_STREAM, 7901), (socket.SOCK_DGRAM, 7902)):
    sock = socket.socket(socket.AF_INET, kind)
    sock.bind(("198.51.100.2", port))
    if kind == socket.SOCK_STREAM:
        sock.listen()
    selector.register(sock, selectors.EVENT_READ)
print("ready", flush=True)
while True:
    for key, _ in selector.select():
        sock = key.fileobj
        if sock.type == socket.SOCK_DGRAM:
            data, peer = sock.recvfrom(1024)
            sock.sendto(peer[0].encode(), peer)
        else:
            conn, peer = sock.accept()
            with conn:
                conn.recv(1024)
                conn.sendall(peer[0].encode())
PY
ip netns exec loop-wan python3 "$work/echo.py" >"$work/wan.log" &
wan=$!
trap 'kill ${daemon:+"$daemon"} "$wan" 2>/dev/null || true; wait; ip netns del loop-client; ip netns del loop-wan' EXIT

cat >"$work/config.yaml" <<'YAML'
lan: {interface: br-loop}
dns: {listen: "0.0.0.0:5354", upstreams: ["udp://198.51.100.2:53"]}
intercept: {mode: tproxy, tcp_port: 7901, udp_port: 7902}
networks:
  - {name: LAN, cidr: 192.168.77.0/24, mode: split}
YAML
/work/keenproxy -config "$work/config.yaml" -rule-sets "$work/rules" -watch 1s \
	-iptables "$ipt" -iptables-restore "$restore" >"$work/keenproxy.log" 2>&1 &
daemon=$!
for attempt in $(seq 1 50); do
	if "$ipt" -t nat -C PREROUTING -j KEENPROXY_TCP 2>/dev/null &&
		"$ipt" -t mangle -C PREROUTING -j KEENPROXY_UDP 2>/dev/null &&
		grep -qx ready "$work/wan.log"; then
		break
	fi
	kill -0 "$daemon" && [ "$attempt" -lt 50 ] || fail "startup"
	sleep 0.1
done

# probe KIND ADDR PORT prints the reply, "closed" when the peer closes or
# resets the connection, or "no reply" after the timeout.
probe() {
	ip netns exec loop-client python3 - "$@" <<'PY'
import socket
import sys

kind, addr, port = sys.argv[1:]
with socket.socket(socket.AF_INET, socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM) as sock:
    sock.settimeout(2)
    try:
        sock.connect((addr, int(port)))
        sock.send(b"GET / HTTP/1.1\r\nHost: loop.test\r\n\r\n")
        reply = sock.recv(1024).decode()
        print(reply or "closed")
    except ConnectionResetError:
        print("closed")
    except (ConnectionError, TimeoutError):
        print("no reply")
PY
}
fds() { ls "/proc/$daemon/fd" | wc -l; }

# Ordinary intercepted traffic to a remote host on the same ports still works.
r=$(probe tcp 198.51.100.2 7901)
[ "$r" = "198.51.100.1" ] || fail "intercepted TCP to a remote port 7901: '$r'"
r=$(probe udp 198.51.100.2 7902)
[ "$r" = "198.51.100.1" ] || fail "intercepted UDP to a remote port 7902: '$r'"
echo "ok   intercepted TCP and UDP to remote listener-numbered ports still pass"

# Check both ends of the TCP range as well as the separate UDP listener.
for target in tcp:7901 tcp:7932 udp:7902; do
	kind=${target%:*}
	port=${target#*:}
	sleep 1
	before=$(fds)
	r=$(probe "$kind" 192.168.77.1 "$port")
	sleep 1
	kill -0 "$daemon" || fail "daemon exited after a direct $kind connection"
	after=$(fds)
	echo "     direct $kind to 192.168.77.1:$port: reply '$r', daemon fds $before -> $after"
	[ $((after - before)) -lt 8 ] || fail "direct $kind to port $port loops: fds $before -> $after"
	[ "$kind" = udp ] || [ "$r" = closed ] || fail "direct TCP to port $port was not closed: '$r'"
done
echo "ok   direct TCP and UDP to the interception listeners do not loop"

# The wildcard UDP socket also receives the LAN's directed broadcast and the
# all-hosts multicast group that every interface joins.
for addr in 192.168.77.255 224.0.0.1; do
	before=$(fds)
	ip netns exec loop-client python3 - "$addr" <<'PY'
import socket
import sys

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.sendto(b"loop", (sys.argv[1], 7902))
PY
	sleep 1
	kill -0 "$daemon" || fail "daemon exited after a broadcast to $addr"
	after=$(fds)
	echo "     broadcast/multicast udp to $addr:7902: daemon fds $before -> $after"
	[ $((after - before)) -lt 8 ] || fail "broadcast/multicast to $addr:7902 loops: fds $before -> $after"
done
echo "ok   a directed broadcast or multicast to the UDP listener port does not loop"

# A local route added after startup (not bound as an interface address) must
# also be classified as local via RT_TABLE_LOCAL without breaking transit.
ip route add local 203.0.113.77/32 dev lo
sleep 0.5
for target in tcp:7901 tcp:7932 udp:7902; do
	kind=${target%:*}
	port=${target#*:}
	before=$(fds)
	r=$(probe "$kind" 203.0.113.77 "$port")
	sleep 1
	kill -0 "$daemon" || fail "daemon exited after a local-route $kind connection"
	after=$(fds)
	echo "     local-route $kind to 203.0.113.77:$port: reply '$r', daemon fds $before -> $after"
	[ $((after - before)) -lt 8 ] || fail "local-route $kind to port $port loops: fds $before -> $after"
	[ "$kind" = udp ] || [ "$r" = closed ] || fail "local-route TCP to port $port was not closed: '$r'"
done
echo "ok   local-route TCP and UDP destinations do not loop"

# Confirm both listeners still actively serve transit traffic after rejections.
r=$(probe tcp 198.51.100.2 7901)
[ "$r" = "198.51.100.1" ] || fail "post-rejection intercepted TCP to remote port 7901: '$r'"
r=$(probe udp 198.51.100.2 7902)
[ "$r" = "198.51.100.1" ] || fail "post-rejection intercepted UDP to remote port 7902: '$r'"
echo "ok   intercepted TCP and UDP to remote listener-numbered ports still pass after rejections"
