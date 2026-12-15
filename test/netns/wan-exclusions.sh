# Sourced by run.sh while the shared LAN, HTTP, UDP echo and DNS peers are up.

wan_apply() ( # phase, primary ingress, WAN, comma-separated additional WANs, additional ingress names
	phase=$1
	shift
	python3 -c '
import json, sys
c = json.load(sys.stdin)
primary, wan, extra_wans, *extra_ingress = sys.argv[1:]
c["lan"] = {"interface": primary, "wan": wan}
if extra_wans:
    c["lan"]["additional_wans"] = extra_wans.split(",")
if extra_ingress:
    c["lan"]["additional_interfaces"] = extra_ingress
print(json.dumps(c))
' "$@" </tmp/wan-exclusions-baseline.json | multi_lan_apply "$phase"
)

# Give br0 a direct return path only for these probes. Without this, a DNS
# block, HTTP timeout or missing UDP reply could be mistaken for an exclusion.
api_get config >/tmp/wan-exclusions-baseline.json
ip -n wan route add 192.168.77.10/32 via 198.51.100.1

wan_apply 'legacy WAN port' br0 veth-79 '' lan78 br2
probe_lan client78 192.168.78.10 0.0.0.0      198.51.100.1 22500
probe_lan client79 192.168.79.10 198.51.100.2 192.168.79.10 22510
ok "legacy lan.wan string excludes the WAN port's bridge from TCP, UDP and DNS interception"

# The model rejects a literal ingress/WAN overlap. An altname overlap reaches
# live classification, where both names must resolve to the same link.
standby_altname=kp-standby
if ip link property add dev lan78 altname "$standby_altname"; then
	wan_apply 'explicit standby WANs' br0 veth-w "$standby_altname,veth-79" lan78 br2
else
	standby_altname=
	echo "skip WAN altname variant: ip link property add failed"
	wan_apply 'explicit WAN bridge port' br0 veth-w 'lan78,veth-79' br2
fi
probe_lan client   192.168.77.10 0.0.0.0      198.51.100.1 22520
probe_lan client78 192.168.78.10 198.51.100.2 192.168.78.10 22530
probe_lan client79 192.168.79.10 198.51.100.2 192.168.79.10 22540
ok "additional_wans excludes the WAN bridge port and any configured standby altname without default routes"

# Limit the competing defaults to one test destination. The container's real
# default and the HTTP, UDP and DNS endpoints keep their original routes.
ip -n wan addr add 192.0.2.62/32 dev lo
ip -n client78 addr add 192.0.2.62/32 dev lo
ip rule add pref 10443 to 192.0.2.62/32 lookup 4243
ip route add default via 198.51.100.2 dev veth-w table 4243 metric 10
ip route add default via 192.168.78.10 dev lan78 table 4243 metric 20
ip route get 192.0.2.62 | grep -Fq 'dev veth-w table 4243' || fail "primary default was not selected"
ping -n -c1 -W2 192.0.2.62 >/dev/null || fail "primary WAN cannot reach the test destination"
ip route del default via 198.51.100.2 dev veth-w table 4243 metric 10
ip route get 192.0.2.62 | grep -Fq 'dev lan78 table 4243' || fail "standby default was not selected"
ping -n -c1 -W2 192.0.2.62 >/dev/null || fail "standby WAN cannot reach the test destination"
probe_lan client78 192.168.78.10 198.51.100.2 192.168.78.10 22550
probe_lan client   192.168.77.10 0.0.0.0      198.51.100.1 22560
ok "standby takeover without Apply does not expose the new uplink to TCP, UDP or DNS interception"

ip route del default via 192.168.78.10 dev lan78 table 4243 metric 20
ip rule del pref 10443

issue_264_interfaces() ( # phase, then name:status:reason fragment expectations
	phase=$1
	shift
	api_get interfaces | python3 -c '
import json, sys

rows = {row["name"]: row for row in json.load(sys.stdin)}
labels = {"br0": "Main apartment", "br2": "Visitor segment", "eth3": "Upstream fiber"}
for name, label in labels.items():
    assert rows[name].get("label") == label, rows[name]
for check in sys.argv[1:]:
    name, status, reason = check.split(":", 2)
    row = rows[name]
    actual_reason = row["ingress_reason"]
    assert row["ingress"] == status and all(part in actual_reason.lower() for part in reason.lower().split("|")), row
    print("{}: {} / {} / {}".format(name, row.get("label", name), status, row["ingress_reason"]))
# Firmware discovers eth3 as WAN whether or not it was selected for interception.
isp = rows["eth3"]
assert isp["role"] == "wan" and "Keenetic WAN role" in isp["discovery_warning"], isp
# Only the live show ip policy response identifies this other uplink.
policy = rows["veth-w"]
assert policy["ingress"] == "unselected" and policy["role"] == "wan", policy
assert "Keenetic policy egress" in policy["discovery_warning"], policy
' "$@" || fail "#264 $phase: interface API evidence"
	grep -Fxq 'show ip policy' /tmp/wan-exclusions-ndmc.log || fail "#264 $phase: show ip policy was not invoked"
)

probe_issue_264() ( # phase, fresh source port base, expected br2 API state
	answer=$(ip netns exec client dig -b 192.168.77.10 +short +time=2 +tries=1 \
		@198.51.100.3 "$2-issue-264.ads.test" A) || fail "#264 $1 DNS probe"
	br2_reason=installed
	[ "$3" = active ] || br2_reason='not configured'
	case "$answer" in
	0.0.0.0)
		probe_lan client 192.168.77.10 0.0.0.0 198.51.100.1 "$2"
		issue_264_interfaces "$1" 'br0:active:installed' "br2:$3:$br2_reason" 'eth3:unselected:not configured'
		ok "#264 $1: desired br0 DNS/TCP/UDP interception observed"
		;;
	198.51.100.2)
		probe_lan client 192.168.77.10 198.51.100.2 192.168.77.10 "$2"
		issue_264_interfaces "$1" 'br0:skipped:ambiguous|default route|table 4096' "br2:$3:$br2_reason" 'eth3:unselected:not configured'
		echo "GAP #264 $1: desired br0 DNS/TCP/UDP interception; observed native forwarding with the secondary default"
		;;
	*) fail "#264 $1 returned unexpected DNS answer '$answer'" ;;
	esac
)

# Reproduce #264 with a real main default on eth3 and its secondary marked
# default on the numbered br0. The NDMS fixture deliberately reports no
# policy for the Linux-only table; the daemon still sees that table in netlink.
ip link set lan78 down
ip link set lan78 name eth3
ip link set eth3 up
# Prepend at the same metric as the ambient container default without deleting it.
ip route prepend default via 192.168.78.10 dev eth3
ip route get 192.0.2.62 | grep -Fq 'dev eth3' || fail "#264 main default did not select eth3"
ping -n -c1 -W2 192.0.2.62 >/dev/null || fail "#264 eth3 cannot reach the test destination"
ip route add default dev br0 table 4096 scope link metric 1000
ip rule add pref 100 fwmark 0xffffaaa lookup 4096
ip route get 192.0.2.62 mark 0xffffaaa | grep -Fq 'dev br0 table 4096' ||
	fail "#264 marked lookup did not select the secondary br0 default"

[ ! -e /bin/ndmc ] && [ ! -e /var/run/ndm.core.socket ] || fail "#264 requires a disposable NDMS fixture"
: >/tmp/wan-exclusions-ndmc.log
cat >/bin/ndmc <<'SH'
#!/bin/sh
case "$*" in
'-c show interface')
	cat <<'NDM'
Interface, name = Home:
             id: Bridge0
    system-name: br0
    description: Main apartment
        address: 192.168.77.1
         global: no
      defaultgw: no
Interface, name = Guest:
             id: Bridge2
    system-name: br2
    description: Visitor segment
        address: 192.168.79.1
         global: no
      defaultgw: no
Interface, name = ISP:
             id: GigabitEthernet0/Vlan2
    system-name: eth3
    description: Upstream fiber
        address: 192.168.78.1
         global: yes
      defaultgw: yes
NDM
	;;
'-c show ip policy')
	echo 'show ip policy' >>/tmp/wan-exclusions-ndmc.log
	cat <<'NDM'
policy, name = Other:
    table: 4097
    route:
        destination: 0.0.0.0/0
            gateway: 198.51.100.2
          interface: veth-w
NDM
	;;
*) exit 2 ;;
esac
SH
chmod +x /bin/ndmc
python3 -c 'import socket; s = socket.socket(socket.AF_UNIX); s.bind("/var/run/ndm.core.socket")'

wan_apply '#264 br0 only' br0 '' ''
probe_issue_264 'br0 only' 22570 unselected
probe_lan client79 192.168.79.10 198.51.100.2 192.168.79.10 22670
ok "#264 br2 before Apply: native DNS/TCP/UDP forwarding observed"
wan_apply '#264 add br2' br0 '' '' br2
probe_issue_264 'after adding br2 through Apply' 22580 active
probe_lan client79 192.168.79.10 0.0.0.0 198.51.100.1 22590
ok "#264 br2 after Apply: DNS/TCP/UDP interception observed"
wan_apply '#264 main default WAN candidate' br0 '' '' br2 eth3
probe_lan client78 192.168.78.10 198.51.100.2 192.168.78.10 22600
issue_264_interfaces 'main default WAN candidate' 'br2:active:installed' 'eth3:skipped:Keenetic WAN role'
ok "#264 eth3: native DNS/TCP/UDP forwarding observed"

ip rule del pref 100 fwmark 0xffffaaa lookup 4096
ip route del default dev br0 table 4096 scope link metric 1000
wan_apply '#264 control without secondary default' br0 '' '' br2
probe_lan client   192.168.77.10 0.0.0.0 198.51.100.1 22610
probe_lan client79 192.168.79.10 0.0.0.0 198.51.100.1 22620
issue_264_interfaces 'control without secondary default' 'br0:active:installed' 'br2:active:installed' 'eth3:unselected:not configured'
ok "#264 control without the secondary default intercepts DNS, TCP and UDP on both bridges"

rm /bin/ndmc /var/run/ndm.core.socket /tmp/wan-exclusions-ndmc.log
ip route del default via 192.168.78.10 dev eth3
ip link set eth3 down
ip link set eth3 name lan78
ip link set lan78 up

# Independent safety counterexample: Linux really sends traffic through this
# policy-only WAN, even though its interface is a plausible numbered LAN.
wan_apply 'remove explicit WAN exclusions' br0 veth-w '' lan78 br2
probe_lan client78 192.168.78.10 0.0.0.0 198.51.100.1 22630
ip rule add pref 10443 to 192.0.2.62/32 lookup 4243
ip route add default via 192.168.78.10 dev lan78 table 4243
ip route get 192.0.2.62 from 192.168.77.10 iif br0 | grep -Fq 'dev lan78 table 4243' ||
	fail "traffic from br0 did not select the policy-only WAN"
ip netns exec client ping -n -c1 -W2 192.0.2.62 >/dev/null || fail "traffic cannot cross the policy-only WAN"
wait_ingress lan78 absent || { iptables-save; fail "policy-only WAN did not retire its ingress rules"; }
probe_lan client78 192.168.78.10 198.51.100.2 192.168.78.10 22640
probe_lan client79 192.168.79.10 0.0.0.0      198.51.100.1 22650
ok "a real policy-only WAN stays direct while br2 keeps TCP, UDP and DNS interception"

wan_apply 'policy-only WAN as sole ingress' lan78 veth-w ''
probe_lan client78 192.168.78.10 198.51.100.2 192.168.78.10 22660
ok "a real policy-only WAN stays direct even when it is the sole configured ingress"

ip rule del pref 10443
ip route del default via 192.168.78.10 dev lan78 table 4243
ip -n client78 addr del 192.0.2.62/32 dev lo
ip -n wan addr del 192.0.2.62/32 dev lo
if [ -n "$standby_altname" ]; then
	ip link property del dev lan78 altname "$standby_altname"
fi
multi_lan_apply 'restore baseline after WAN exclusions' </tmp/wan-exclusions-baseline.json
ip -n wan route del 192.168.77.10/32 via 198.51.100.1
