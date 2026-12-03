#!/bin/sh
# Run the native ECH route-selection test against a second Entware architecture.
# The update/rollback checks need the ARM64 release assets, so this scenario
# stages only the current candidate and the real cross-architecture feed.
set -eu

[ -f /.dockerenv ] && [ -f /work/keenproxy-detour-test ] ||
    { echo 'Run this scenario with make integration-entware KP_ENTWARE_ARCH=amd64' >&2; exit 1; }
. /work/topology.sh

/work/keenproxy-detour-test -test.list '^TestPlatformNativeECHRouting$' | grep -qx TestPlatformNativeECHRouting
output=$(KP_PLATFORM_IPTABLES=/opt/sbin/iptables KP_PLATFORM_IPTABLES_RESTORE=/opt/sbin/iptables-restore \
    /work/keenproxy-detour-test -test.run '^TestPlatformNativeECHRouting$' -test.v 2>&1) || {
    printf '%s\n' "$output"
    exit 1
}
printf '%s\n' "$output"
printf '%s\n' "$output" | grep -q '^--- PASS: TestPlatformNativeECHRouting'
echo "PASS: native ECH routing on the ${KP_ENTWARE_ARCH:-arm64} Entware feed"
