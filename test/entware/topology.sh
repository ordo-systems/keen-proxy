#!/bin/sh
# Shared disposable-router prerequisites for the Entware scenarios: the real
# package feed, its firewall tools, and the routed IPv4 LAN/WAN veth pair.
# The caller selects the feed architecture and checks its own mounts first.

actual_arch=$(dpkg --print-architecture)
if [ "$actual_arch" != "$KP_ENTWARE_ARCH" ]; then
    echo "Expected Debian $KP_ENTWARE_ARCH userspace, found $actual_arch" >&2
    exit 1
fi

# Provisioning fetches from external hosts are retried with bounded backoff.
# A fetch that keeps failing is still fatal, and the controller, firewall and
# traffic checks after provisioning still run once.
apt-get -qq -o Acquire::Retries=5 update
apt-get -qq -o Acquire::Retries=5 install -y --no-install-recommends ca-certificates curl wget iproute2 \
    iputils-ping procps >/dev/null
mkdir -p /opt/bin /opt/etc /opt/tmp /opt/var/lock
feed=${KP_ENTWARE_FEED:-https://bin.entware.net/aarch64-k3.10}
fetch() {
    curl -fsSL --retry 5 --retry-all-errors --retry-max-time 120 --connect-timeout 10 --max-time 30 "$1" -o "$2"
}
fetch "$feed/installer/opkg" /opt/bin/opkg
fetch "$feed/installer/opkg.conf" /opt/tmp/opkg.conf
sed s,http://,https://, /opt/tmp/opkg.conf > /opt/etc/opkg.conf
chmod 755 /opt/bin/opkg
# The feed's opkg invokes GNU Wget, which retries each file a few seconds apart.
cat >/opt/tmp/entware.wgetrc <<'WGETRC'
retry_on_http_error = 429,500,502,503,504
retry_connrefused = on
tries = 3
timeout = 20
WGETRC
# A feed outage can outlast Wget's retries. Rerun opkg, which skips packages it
# already installed, only when it reports a failed download; any other opkg
# error is fatal at once.
opkg_fetch() {
    attempt=1
    while :; do
        status=0
        WGETRC=/opt/tmp/entware.wgetrc /opt/bin/opkg "$@" >/opt/tmp/opkg.log 2>&1 || status=$?
        cat /opt/tmp/opkg.log
        [ "$status" -eq 0 ] && return 0
        if [ "$attempt" -ge 4 ] || ! grep -q 'opkg_download: Failed to download' /opt/tmp/opkg.log; then
            echo "opkg $* failed with status $status" >&2
            return "$status"
        fi
        echo "opkg $* could not download from the feed (attempt $attempt); retrying in $((attempt * 15))s" >&2
        sleep $((attempt * 15))
        attempt=$((attempt + 1))
    done
}
opkg_fetch update
opkg_fetch install entware-opt iptables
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
