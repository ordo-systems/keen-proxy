#!/bin/sh
# Strict #264 acceptance; run by the netns fixture or on a captured integration log.
set -eu

if [ "$#" -ne 1 ] || [ ! -f "$1" ] || [ ! -r "$1" ]; then
	echo "Usage: sh $0 <integration-log>" >&2
	exit 2
fi

status=0
if grep '^GAP #264 ' <"$1" >&2; then
	status=1
fi
while IFS= read -r evidence; do
	if ! grep -Fxq "ok   #264 $evidence" <"$1"; then
		echo "Missing #264 packet evidence: $evidence" >&2
		status=1
	fi
done <<'EVIDENCE'
br0 only: desired br0 DNS/TCP/UDP interception observed
after adding br2 through Apply: desired br0 DNS/TCP/UDP interception observed
br2 before Apply: native DNS/TCP/UDP forwarding observed
br2 after Apply: DNS/TCP/UDP interception observed
eth3: native DNS/TCP/UDP forwarding observed
control without the secondary default intercepts DNS, TCP and UDP on both bridges
without confirmation: br0 forwards DNS/TCP/UDP natively
confirmation Apply: both br0 and br2 intercept DNS/TCP/UDP
restart: confirmed br0 and br2 still intercept DNS/TCP/UDP
known WAN veto: both forged requests rejected; policy-only WAN forwards DNS/TCP/UDP natively
topology veto: saved stale consent leaves br0 native and a new stale Apply is rejected
standby Apply: strict single br0 forwards DNS/TCP/UDP natively
standby removal: strict single br0 still forwards DNS/TCP/UDP natively
single confirmation Apply: strict br0 intercepts DNS/TCP/UDP without br2
single first Apply: standby and br0 consent persist; DNS/TCP/UDP intercepted before and after Apply and after restart
legacy unreachable default: br0 intercepts DNS/TCP/UDP; strict skips br0
legacy IPv6 default: br0 intercepts DNS/TCP/UDP; strict skips br0
legacy second IPv4 default: br0 intercepts DNS/TCP/UDP; strict skips br0
EVIDENCE
[ "$status" -eq 0 ] || exit "$status"
echo "PASS: #264 required packet evidence is present with no reported gap"
