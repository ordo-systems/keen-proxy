#!/bin/sh
# Shared disposable-router prerequisites for the Entware scenarios: the real
# package feed, its firewall tools, and the routed IPv4 LAN/WAN veth pair.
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
curl -fsSL --retry 3 --retry-max-time 45 --max-time 20 "$feed/installer/opkg" -o /opt/bin/opkg
curl -fsSL --retry 3 --retry-max-time 45 --max-time 20 "$feed/installer/opkg.conf" -o /opt/tmp/opkg.conf
sed s,http://,https://, /opt/tmp/opkg.conf > /opt/etc/opkg.conf
chmod 755 /opt/bin/opkg
# The feed's opkg invokes GNU Wget. Retry transient HTTP failures during
# provisioning only; controller, firewall and traffic checks still run once.
cat >/opt/tmp/entware.wgetrc <<'WGETRC'
retry_on_http_error = 500,502,503,504
tries = 3
timeout = 20
WGETRC
WGETRC=/opt/tmp/entware.wgetrc /opt/bin/opkg update
WGETRC=/opt/tmp/entware.wgetrc /opt/bin/opkg install entware-opt iptables
test -x /opt/bin/sh
test -x /opt/etc/init.d/rc.unslung
/opt/sbin/iptables --version
/opt/sbin/iptables -w -t filter -S

for side in lan wan; do
    ip netns add "$side"
    ip link add "kp-$side" type veth peer name eth0 netns "$side"
    ip link set "kp-$side" up
    ip -n "$side" link set eth0 up
done
ip addr add 192.0.2.1/24 dev kp-lan
ip addr add 198.51.100.1/24 dev kp-wan
ip -n lan addr add 192.0.2.2/24 dev eth0
ip -n wan addr add 198.51.100.2/24 dev eth0
ip -n lan route add default via 192.0.2.1
ip -n wan route add default via 198.51.100.1
echo 1 >/proc/sys/net/ipv4/ip_forward
