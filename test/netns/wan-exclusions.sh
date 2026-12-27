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
policy = rows["kp-policy264"]
assert policy["role"] == "wan", policy
assert "Keenetic policy egress" in policy["discovery_warning"], policy
assert not isp.get("lan_confirmation_candidate") and not policy.get("lan_confirmation_candidate"), (isp, policy)
' "$@" || fail "#264 $phase: interface API evidence"
	grep -Fxq 'show ip policy' /tmp/wan-exclusions-ndmc.log || fail "#264 $phase: show ip policy was not invoked"
)

issue_264_start() {
	start_main "$issue_dir/config.yaml" "$issue_dir/rules"
	for i in $(seq 1 50); do
		if api_get config >/dev/null 2>&1 && iptables-save | grep -q ' -i br0 '; then
			return 0
		fi
		kill -0 "$KPID" 2>/dev/null || break
		sleep 0.2
	done
	tail -30 /tmp/keenproxy.log
	fail "#264 daemon did not start with br0 available"
}

issue_264_draft() { # confirmation map, then requested additional ingress names; use live revision
	api_get config | python3 -c '
import json, sys
c = json.load(sys.stdin)
lan = c["lan"]
lan["additional_interfaces"] = sys.argv[2:]
lan["confirmed_lans"] = json.loads(sys.argv[1])
print(json.dumps(c))
' "$@"
}

issue_264_config() { # "legacy"/"strict", confirmation map, then expected additional ingress names
	api_get config | python3 -c '
import json, sys
lan = json.load(sys.stdin)["lan"]
assert lan["interface"] == "br0" and lan.get("strict_ingress", False) == (sys.argv[1] == "strict"), lan
assert (lan.get("confirmed_lans") or {}) == json.loads(sys.argv[2]), lan
assert (lan.get("additional_interfaces") or []) == sys.argv[3:], lan
' "$@" || fail "#264 unexpected saved ingress configuration"
}

issue_264_single_config() { # "legacy"/"strict", confirmation map, then expected standby WANs
	issue_264_config "$1" "$2"
	shift 2
	api_get config | python3 -c '
import json, sys
lan = json.load(sys.stdin)["lan"]
assert (lan.get("additional_wans") or []) == sys.argv[1:], "unexpected saved standby WANs"
' "$@" || fail "#264 unexpected single-ingress WAN configuration"
}

issue_264_standby_apply() ( # phase, confirmation map, then standby WANs (no ingress changes)
	phase=$1
	shift
	api_get config | python3 -c '
import json, sys
c = json.load(sys.stdin)
c["lan"]["confirmed_lans"] = json.loads(sys.argv[1])
c["lan"]["additional_wans"] = sys.argv[2:]
print(json.dumps(c))
' "$@" | multi_lan_apply "$phase"
)

issue_264_digest() {
	api_get interfaces | python3 -c '
import json, re, sys
br0 = next(row for row in json.load(sys.stdin) if row["name"] == "br0")
digest = br0.get("lan_confirmation_candidate", "")
assert re.fullmatch(r"[0-9a-f]{64}", digest), "br0 must have a current confirmation candidate"
print(digest)
'
}

issue_264_reject() ( # phase, confirmation map, then requested additional ingress names
	phase=$1
	shift
	issue_264_draft "$@" >"$issue_dir/rejected-draft.json" || fail "#264 $phase draft"
	code=$(curl -sS -m 15 -o "$issue_dir/rejected.json" -w '%{http_code}' \
		-X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
		--data-binary "@$issue_dir/rejected-draft.json" http://127.0.0.1:8086/api/config) ||
		fail "#264 $phase request"
	[ "$code" = 422 ] || { cat "$issue_dir/rejected.json"; fail "#264 $phase expected HTTP 422, got $code"; }
	grep -Fq 'lan.confirmed_lans' "$issue_dir/rejected.json" ||
		{ cat "$issue_dir/rejected.json"; fail "#264 $phase did not reject the requested confirmation"; }
)

issue_264_ok() { ok "#264 $*" | tee -a "$issue_evidence"; }

issue_264_fresh_single() {
	issue_dir=$(mktemp -d /tmp/wan-264-single.XXXXXX)
	cp /tmp/wan-264-legacy.yaml "$issue_dir/config.yaml"
	issue_264_start
	issue_264_single_config legacy '{}'
}

issue_264_br0_exception() {
	api_get interfaces | python3 -c '
import json, re, sys
br0 = next(row for row in json.load(sys.stdin) if row["name"] == "br0")
state, candidate = sys.argv[1:]
assert br0["ingress"] == state, br0
assert br0.get("legacy_ingress_exception", False) is (state == "active"), br0
assert not br0.get("lan_confirmation_unavailable"), br0
if candidate == "none":
    assert not br0.get("lan_confirmation_candidate"), br0
else:
    assert re.fullmatch(r"[0-9a-f]{64}", br0.get("lan_confirmation_candidate", "")), br0
' "$@" || fail "#264 unexpected br0 compatibility or confirmation state"
}

# Add each extra route only while the daemon is stopped. Start from the same
# legacy file each time; the only live transition is the normal strict Apply.
issue_264_extra_default() ( # variant, fresh source port base
	variant=$1 port=$2
	family=-4 candidate=none
	case "$variant" in
		unreachable)
			candidate=offered
			set -- unreachable default table 4096 metric 4278198272
			;;
		IPv6)
			family=-6
			set -- default dev br0 table 4096 metric 1000
			;;
		'second IPv4')
			# Table 4097 belongs to the unrelated live policy-only WAN.
			set -- default dev br0 table 4098 scope link metric 1000
			;;
		*) fail "#264 unknown route variant: $variant" ;;
	esac
	ip "$family" route add "$@"
	ip -4 route get 192.0.2.62 mark 0xffffaaa | grep -Fq 'dev br0 table 4096' ||
		fail "#264 original marked route missing with $variant default"
	issue_264_fresh_single
	probe_lan client 192.168.77.10 0.0.0.0 198.51.100.1 "$port"
	issue_264_br0_exception active "$candidate"

	issue_264_draft '{}' br2 | multi_lan_apply "#264 add br2 with $variant default"
	issue_264_config strict '{}' br2
	probe_lan client   192.168.77.10 198.51.100.2 192.168.77.10 "$((port + 10))"
	probe_lan client79 192.168.79.10 0.0.0.0      198.51.100.1  "$((port + 20))"
	issue_264_br0_exception skipped "$candidate"

	kill -TERM "$KPID"
	wait "$KPID"
	ip "$family" route del "$@"
	issue_264_ok "legacy $variant default: br0 intercepts DNS/TCP/UDP; strict skips br0"
)

# Reproduce #264 with a real main default on eth3 and its secondary marked
# default on the numbered br0, before starting from the untouched legacy file.
kill -TERM "$KPID"
wait "$KPID"
issue_dir=$(mktemp -d /tmp/wan-264.XXXXXX)
cp /tmp/wan-264-legacy.yaml "$issue_dir/config.yaml"
grep -Fxq 'lan: {interface: br0}' "$issue_dir/config.yaml" || fail "#264 legacy fixture must have only br0"
issue_evidence=$issue_dir/evidence.log
: >"$issue_evidence"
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

# A distinct live policy-only WAN remains protected even when a user tries
# expert confirmation. Unlike the br0 default, its separate table is in NDMS.
ip netns add client264wan
ip link add kp-policy264 type veth peer name eth0 netns client264wan
ip addr add 192.168.74.1/24 dev kp-policy264
ip link set kp-policy264 up
ip -n client264wan addr add 192.168.74.10/24 dev eth0
ip -n client264wan addr add 192.0.2.63/32 dev lo
ip -n client264wan link set eth0 up
ip -n client264wan link set lo up
ip -n client264wan route add default via 192.168.74.1
ip -n wan route add 192.168.74.0/24 via 198.51.100.1
ip rule add pref 10444 to 192.0.2.63/32 lookup 4097
ip route add default via 192.168.74.10 dev kp-policy264 table 4097
ip route get 192.0.2.63 from 192.168.77.10 iif br0 | grep -Fq 'dev kp-policy264 table 4097' ||
	fail "#264 policy-only WAN lookup"
ip netns exec client ping -n -c1 -W2 192.0.2.63 >/dev/null || fail "#264 policy-only WAN cannot forward"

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
            gateway: 192.168.74.10
          interface: kp-policy264
NDM
	;;
*) exit 2 ;;
esac
SH
chmod +x /bin/ndmc
python3 -c 'import socket; s = socket.socket(socket.AF_UNIX); s.bind("/var/run/ndm.core.socket")'

# A separate store lets a WAN-list-only edit activate strict mode without
# consuming the untouched legacy baseline for the br2 scenario below.
(
	issue_264_fresh_single
	probe_lan client 192.168.77.10 0.0.0.0 198.51.100.1 22750
	issue_264_standby_apply '#264 add unrelated standby to single br0' '{}' veth-w
	issue_264_single_config strict '{}' veth-w
	probe_lan client 192.168.77.10 198.51.100.2 192.168.77.10 22760
	issue_264_interfaces 'single br0 after standby Apply' 'br0:skipped:table 4096' 'br2:unselected:not configured'
	issue_264_ok 'standby Apply: strict single br0 forwards DNS/TCP/UDP natively'

	issue_264_standby_apply '#264 remove last standby from single br0' '{}'
	issue_264_single_config strict '{}'
	probe_lan client 192.168.77.10 198.51.100.2 192.168.77.10 22770
	issue_264_interfaces 'single br0 after standby removal' 'br0:skipped:table 4096' 'br2:unselected:not configured'
	issue_264_ok 'standby removal: strict single br0 still forwards DNS/TCP/UDP natively'

	digest=$(issue_264_digest) || fail "#264 single-ingress confirmation candidate"
	confirmed="{\"br0\":\"$digest\"}"
	issue_264_standby_apply '#264 confirm single br0 after standby removal' "$confirmed"
	issue_264_single_config strict "$confirmed"
	probe_lan client 192.168.77.10 0.0.0.0 198.51.100.1 22780
	issue_264_interfaces 'confirmed single br0 after standby removal' 'br0:active:installed' 'br2:unselected:not configured'
	issue_264_ok 'single confirmation Apply: strict br0 intercepts DNS/TCP/UDP without br2'
	kill -TERM "$KPID"
	wait "$KPID"
)

# The very first Apply may carry the WAN edit and the exact LAN confirmation
# together. Probe on each side of Apply, not during the transition.
(
	issue_264_fresh_single
	probe_lan client 192.168.77.10 0.0.0.0 198.51.100.1 22790
	issue_264_interfaces 'single legacy br0 before combined Apply' 'br0:active:installed' 'br2:unselected:not configured'
	digest=$(issue_264_digest) || fail "#264 legacy single-ingress confirmation candidate"
	confirmed="{\"br0\":\"$digest\"}"
	issue_264_standby_apply '#264 first Apply adds standby and confirms single br0' "$confirmed" veth-w
	issue_264_single_config strict "$confirmed" veth-w
	probe_lan client 192.168.77.10 0.0.0.0 198.51.100.1 22800
	issue_264_interfaces 'single br0 after combined Apply' 'br0:active:installed' 'br2:unselected:not configured'
	kill -TERM "$KPID"
	wait "$KPID"
	issue_264_start
	issue_264_single_config strict "$confirmed" veth-w
	probe_lan client 192.168.77.10 0.0.0.0 198.51.100.1 22810
	issue_264_interfaces 'single br0 after combined Apply and restart' 'br0:active:installed' 'br2:unselected:not configured'
	issue_264_ok 'single first Apply: standby and br0 consent persist; DNS/TCP/UDP intercepted before and after Apply and after restart'
	kill -TERM "$KPID"
	wait "$KPID"
)

issue_264_extra_default unreachable 22820
issue_264_extra_default IPv6 22850
issue_264_extra_default 'second IPv4' 22880

issue_264_start
issue_264_config legacy '{}'
probe_lan client 192.168.77.10 0.0.0.0 198.51.100.1 22570
issue_264_interfaces 'legacy br0 only' 'br0:active:installed' 'br2:unselected:not configured' 'eth3:unselected:not configured'
issue_264_br0_exception active offered
issue_264_ok 'br0 only: desired br0 DNS/TCP/UDP interception observed'
probe_lan client79 192.168.79.10 198.51.100.2 192.168.79.10 22670
issue_264_ok 'br2 before Apply: native DNS/TCP/UDP forwarding observed'

issue_264_draft '{}' br2 | multi_lan_apply '#264 add br2 without confirmation'
issue_264_config strict '{}' br2
probe_lan client 192.168.77.10 198.51.100.2 192.168.77.10 22580
probe_lan client79 192.168.79.10 0.0.0.0 198.51.100.1 22590
issue_264_interfaces 'without confirmation' 'br0:skipped:table 4096' 'br2:active:installed'
issue_264_ok 'without confirmation: br0 forwards DNS/TCP/UDP natively'
issue_264_ok 'br2 after Apply: DNS/TCP/UDP interception observed'

digest=$(issue_264_digest) || fail "#264 authenticated confirmation candidate"
confirmed="{\"br0\":\"$digest\"}"
issue_264_draft "$confirmed" br2 | multi_lan_apply '#264 confirm br0 through normal Apply'
issue_264_config strict "$confirmed" br2
probe_lan client   192.168.77.10 0.0.0.0 198.51.100.1 22680
probe_lan client79 192.168.79.10 0.0.0.0 198.51.100.1 22690
issue_264_interfaces 'after confirmation' 'br0:active:installed' 'br2:active:installed'
issue_264_ok 'after adding br2 through Apply: desired br0 DNS/TCP/UDP interception observed'
issue_264_ok 'confirmation Apply: both br0 and br2 intercept DNS/TCP/UDP'

kill -TERM "$KPID"
wait "$KPID"
issue_264_start
issue_264_config strict "$confirmed" br2
probe_lan client   192.168.77.10 0.0.0.0 198.51.100.1 22700
probe_lan client79 192.168.79.10 0.0.0.0 198.51.100.1 22710
issue_264_interfaces 'after restart' 'br0:active:installed' 'br2:active:installed'
issue_264_ok 'restart: confirmed br0 and br2 still intercept DNS/TCP/UDP'

issue_264_draft "$confirmed" br2 eth3 kp-policy264 | multi_lan_apply '#264 request both known WANs as ordinary ingress'
issue_264_reject 'forged main WAN confirmation' \
	"{\"br0\":\"$digest\",\"eth3\":\"$digest\"}" br2 eth3 kp-policy264
issue_264_reject 'forged policy-only WAN confirmation' \
	"{\"br0\":\"$digest\",\"kp-policy264\":\"$digest\"}" br2 eth3 kp-policy264
issue_264_config strict "$confirmed" br2 eth3 kp-policy264
probe_lan client78 192.168.78.10 198.51.100.2 192.168.78.10 22600
probe_lan client264wan 192.168.74.10 198.51.100.2 192.168.74.10 22720
issue_264_interfaces 'known WANs' 'br0:active:installed' 'br2:active:installed' \
	'eth3:skipped:Keenetic WAN role' 'kp-policy264:skipped:Keenetic policy egress'
issue_264_ok 'eth3: native DNS/TCP/UDP forwarding observed'
issue_264_ok 'known WAN veto: both forged requests rejected; policy-only WAN forwards DNS/TCP/UDP natively'

# Retaining consent must not silently authorize changed topology. Replace the
# metric in the same table without creating a moment with no br0 default.
ip route add default dev br0 table 4096 scope link metric 1001
ip route del default dev br0 table 4096 scope link metric 1000
wait_ingress br0 absent || { iptables-save; fail "#264 stale consent kept br0 rules"; }
issue_264_config strict "$confirmed" br2 eth3 kp-policy264
new_digest=$(issue_264_digest) || fail "#264 changed topology should offer a new candidate"
[ "$new_digest" != "$digest" ] || fail "#264 route metric change did not invalidate consent"
probe_lan client   192.168.77.10 198.51.100.2 192.168.77.10 22730
probe_lan client79 192.168.79.10 0.0.0.0      198.51.100.1 22740
issue_264_interfaces 'stale saved confirmation' 'br0:skipped:table 4096|confirmation no longer matches' 'br2:active:installed'
issue_264_draft '{}' br2 eth3 kp-policy264 | multi_lan_apply '#264 remove stale confirmation'
issue_264_reject 're-submitted stale br0 confirmation' "$confirmed" br2 eth3 kp-policy264
issue_264_config strict '{}' br2 eth3 kp-policy264
issue_264_ok 'topology veto: saved stale consent leaves br0 native and a new stale Apply is rejected'

ip rule del pref 100 fwmark 0xffffaaa lookup 4096
ip route del default dev br0 table 4096 scope link metric 1001
issue_264_draft '{}' br2 | multi_lan_apply '#264 control without secondary default'
probe_lan client   192.168.77.10 0.0.0.0 198.51.100.1 22610
probe_lan client79 192.168.79.10 0.0.0.0 198.51.100.1 22620
issue_264_interfaces 'control without secondary default' 'br0:active:installed' 'br2:active:installed' 'eth3:unselected:not configured'
issue_264_ok 'control without the secondary default intercepts DNS, TCP and UDP on both bridges'
sh /work/test/netns/check-264.sh "$issue_evidence"

kill -TERM "$KPID"
wait "$KPID"
rm /bin/ndmc /var/run/ndm.core.socket /tmp/wan-exclusions-ndmc.log
ip rule del pref 10444
ip route del default via 192.168.74.10 dev kp-policy264 table 4097
ip -n wan route del 192.168.74.0/24 via 198.51.100.1
ip netns del client264wan
ip route del default via 192.168.78.10 dev eth3
ip link set eth3 down
ip link set eth3 name lan78
ip link set lan78 up
start_main
wait_ingress br0 present || { tail -30 /tmp/keenproxy.log; fail "#264 original daemon did not recover"; }

tproxy_route() { # ingress, client IPv4
	ip -4 route get 198.51.100.2 from "$2" iif "$1" mark 0x2000
}

# Independent safety counterexample: Linux really sends traffic through this
# policy-only WAN, even though its interface is a plausible numbered LAN.
wan_apply 'remove explicit WAN exclusions' br0 veth-w '' lan78 br2
probe_lan client78 192.168.78.10 0.0.0.0 198.51.100.1 22630
tproxy_route lan78 192.168.78.10 | grep -q '^local ' || fail "eligible lan78 has no TPROXY policy route"
ip -4 monitor route rule >/tmp/policy-monitor.log 2>&1 &
policy_monitor=$!
# Wait until the monitor has subscribed, or it could miss the events checked below.
for i in $(seq 1 50); do
	ip rule add pref 10442 to 192.0.2.61/32 lookup 4242
	ip rule del pref 10442
	grep -q '10442:' /tmp/policy-monitor.log && break
	sleep 0.1
done
grep -q '10442:' /tmp/policy-monitor.log || fail "ip monitor did not start reporting policy rules"
ip rule add pref 10443 to 192.0.2.62/32 lookup 4243
ip route add default via 192.168.78.10 dev lan78 table 4243
ip route get 192.0.2.62 from 192.168.77.10 iif br0 | grep -Fq 'dev lan78 table 4243' ||
	fail "traffic from br0 did not select the policy-only WAN"
ip netns exec client ping -n -c1 -W2 192.0.2.62 >/dev/null || fail "traffic cannot cross the policy-only WAN"
wait_ingress lan78 absent || { iptables-save; fail "policy-only WAN did not retire its ingress rules"; }
probe_lan client78 192.168.78.10 198.51.100.2 192.168.78.10 22640
probe_lan client79 192.168.79.10 0.0.0.0      198.51.100.1 22650
policy_only_route=$(tproxy_route lan78 192.168.78.10) || fail "cannot look up marked traffic from the policy-only WAN"
case "$policy_only_route" in
local\ *) fail "policy-only WAN kept its TPROXY policy route: $policy_only_route" ;;
esac
if ip -4 rule show priority 10100 | grep -q ' iif lan78 '; then fail "policy-only WAN kept its TPROXY policy rule"; fi
tproxy_route br2 192.168.79.10 | grep -q '^local ' || fail "br2 lost its TPROXY policy route"
kill "$policy_monitor"
wait "$policy_monitor" || :
grep -q '^Deleted 10100:.* iif lan78 ' /tmp/policy-monitor.log ||
	{ cat /tmp/policy-monitor.log; fail "monitor did not observe removal of the lan78 policy rule"; }
if grep -Eq '^Deleted (10100:.* iif (br0|br2) |local default .*table 120)' /tmp/policy-monitor.log; then
	cat /tmp/policy-monitor.log
	fail "excluding lan78 interrupted TPROXY policy routing of other interfaces"
fi
ok "a real policy-only WAN stays direct while br2 keeps TCP, UDP and DNS interception"

wan_apply 'policy-only WAN as sole ingress' lan78 veth-w ''
probe_lan client78 192.168.78.10 198.51.100.2 192.168.78.10 22660
sole_rules=$(ip -4 rule show priority 10100)
[ -z "$sole_rules" ] || fail "TPROXY policy rules without eligible ingress: $sole_rules"
ok "a real policy-only WAN stays direct even when it is the sole configured ingress"

# Startup without eligible ingress must still remove an older release's rule.
kill -TERM "$KPID"
wait "$KPID"
ip -4 rule add priority 10100 fwmark 0x2000/0x2000 table 120
start_main
for i in $(seq 1 50); do
	[ -z "$(ip -4 rule show priority 10100)" ] && break
	sleep 0.2
done
[ -z "$(ip -4 rule show priority 10100)" ] ||
	{ tail -30 /tmp/keenproxy.log; fail "startup without eligible ingress kept the legacy policy rule"; }
probe_lan client78 192.168.78.10 198.51.100.2 192.168.78.10 22670
ok "startup without eligible ingress retires a legacy unscoped policy rule"

ip -4 rule add priority 10100 fwmark 0x2000/0x2000 table 120
ip rule del pref 10443
ip route del default via 192.168.78.10 dev lan78 table 4243
wait_ingress lan78 present || { tail -30 /tmp/keenproxy.log; fail "legacy policy rule blocked recovery of lan78"; }
sole_rules=$(ip -4 rule show priority 10100)
[ "$(printf '%s\n' "$sole_rules" | grep -c .)" = 1 ] && printf '%s\n' "$sole_rules" | grep -q ' iif lan78 ' ||
	fail "recovered ingress did not replace the legacy policy rule: $sole_rules"
ok "ingress recovery replaces a legacy unscoped policy rule"
ip -n client78 addr del 192.0.2.62/32 dev lo
ip -n wan addr del 192.0.2.62/32 dev lo
if [ -n "$standby_altname" ]; then
	ip link property del dev lan78 altname "$standby_altname"
fi
multi_lan_apply 'restore baseline after WAN exclusions' </tmp/wan-exclusions-baseline.json
ip -n wan route del 192.168.77.10/32 via 198.51.100.1
