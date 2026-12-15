#!/bin/sh
# Strict #264 acceptance; run separately on the log from make integration.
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
EVIDENCE
[ "$status" -eq 0 ] || exit "$status"
echo "PASS: #264 required packet evidence is present with no reported gap"
