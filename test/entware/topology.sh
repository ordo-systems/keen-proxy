#!/bin/sh
# Shared disposable-router prerequisites for the Entware scenarios: the real
# package feed, its firewall tools, and the routed LAN/WAN veth pair.
# The caller selects the feed architecture and checks its own mounts first.

actual_arch=$(dpkg --print-architecture)
if [ "$actual_arch" != "$KP_ENTWARE_ARCH" ]; then
    echo "Expected Debian $KP_ENTWARE_ARCH userspace, found $actual_arch" >&2
    exit 1
fi

apt-get -qq update
apt-get -qq install -y --no-install-recommends ca-certificates curl wget iproute2 \
    iputils-ping procps >/dev/null
mkdir -p /opt/bin /opt/etc /opt/tmp /opt/var/lock
feed=${KP_ENTWARE_FEED:-https://bin.entware.net/aarch64-k3.10}
curl -fsSL "$feed/installer/opkg" -o /opt/bin/opkg
curl -fsSL "$feed/installer/opkg.conf" | sed s,http://,https://, > /opt/etc/opkg.conf
chmod 755 /opt/bin/opkg
/opt/bin/opkg update
/opt/bin/opkg install entware-opt iptables
test -x /opt/bin/sh
test -x /opt/etc/init.d/rc.unslung
for tool in iptables ip6tables; do
    "/opt/sbin/$tool" --version
    "/opt/sbin/$tool" -w -t filter -S
done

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
echo 1 >/proc/sys/net/ipv4/ip_forward
echo 1 >/proc/sys/net/ipv6/conf/all/forwarding
