package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/stretchr/testify/require"
)

func TestNFTVerifyWithChangingNeighbors(t *testing.T) {
	dir := t.TempDir()
	path, rules := filepath.Join(dir, "config.yaml"), filepath.Join(dir, "rules")
	installedARP, currentARP := filepath.Join(dir, "installed-arp"), filepath.Join(dir, "current-arp")
	inventoryPath, livePath := filepath.Join(dir, "inventory.json"), filepath.Join(dir, "live.json")
	write := func(t *testing.T, path, raw string, mode os.FileMode) {
		t.Helper()
		require.NoError(t, os.WriteFile(path, []byte(raw), mode))
	}
	const config = `firewall: {backend: nftables}
lan: {interface: br-lan}
clients:
  - {mac: "02:00:00:00:00:01", mode: split}
`
	const arp = `IP address HW type Flags HW address Mask Device
192.0.2.%d 0x1 0x2 02:00:00:00:00:01 * br-lan
`
	write(t, path, config, 0o600)
	write(t, installedARP, fmt.Sprintf(arp, 10), 0o600)
	write(t, currentARP, fmt.Sprintf(arp, 20), 0o600)
	write(t, filepath.Join(dir, "nft"), `#!/bin/sh
case "$*" in
  '-j -a list tables') exec /bin/cat "$NFT_TEST_INVENTORY" ;;
  '-j -a -s list table ip keenproxy') exec /bin/cat "$NFT_TEST_LIVE" ;;
  '-c -f -')
    batch=$(/bin/cat)
    case "$batch" in
      *'iifname "br-lan" ip saddr 192.0.2.20/32 meta l4proto tcp redirect'*) exit 0 ;;
    esac
    exit 98 ;;
  *) exit 99 ;;
esac
`, 0o700)
	t.Setenv("PATH", dir)
	t.Setenv("NFT_TEST_INVENTORY", inventoryPath)
	t.Setenv("NFT_TEST_LIVE", livePath)
	readTopology := func(*model.Config) (topology.Topology, error) {
		return topology.Topology{Ingress: topology.IngressSelection{Interfaces: []string{"br-lan"}}}, nil
	}

	const managed = `{"table":{"family":"ip","name":"keenproxy","handle":42,"comment":"keenproxy-managed-v1"}}`
	const fw4 = `{"table":{"family":"inet","name":"fw4","handle":1}}`
	const inventory = `{"nftables":[` + fw4 + `,` + managed + `]}`
	installed := nftVerifySnapshot(managed)
	live := `{"nftables":[` + strings.Join(installed, ",") + `]}`
	noQUIC := slices.DeleteFunc(slices.Clone(installed), func(obj string) bool {
		return strings.Contains(obj, `"quic_guard"`)
	})
	for _, tc := range []struct {
		name, arp, inventory, live, wantError string
	}{
		{name: "same neighbor", arp: installedARP, inventory: inventory, live: live},
		{name: "moved neighbor", arp: currentARP, inventory: inventory, live: live},
		{name: "wrong priority", arp: currentARP, inventory: inventory, live: strings.Replace(live, `"prio":-98`, `"prio":-100`, 1), wantError: "hook tcp_redirect is not active"},
		{name: "wrong policy", arp: currentARP, inventory: inventory, live: strings.Replace(live, `"policy":"accept"`, `"policy":"drop"`, 1), wantError: "hook dns is not active"},
		{name: "missing hook", arp: currentARP, inventory: inventory, live: `{"nftables":[` + strings.Join(noQUIC, ",") + `]}`, wantError: "hook quic_guard is not active"},
		{name: "dormant table", arp: currentARP, inventory: inventory, live: strings.Replace(live, `"handle":42`, `"flags":["dormant"],"handle":42`, 1), wantError: "is not active"},
		{name: "extra chain", arp: currentARP, inventory: inventory, live: strings.TrimSuffix(live, `]}`) + `,{"chain":{"family":"ip","table":"keenproxy","name":"extra"}}]}`, wantError: "is not active"},
		{name: "extra object", arp: currentARP, inventory: inventory, live: strings.TrimSuffix(live, `]}`) + `,{"set":{"family":"ip","table":"keenproxy","name":"extra","type":"ipv4_addr"}}]}`, wantError: "is not active"},
		{name: "wrong DNS port", arp: currentARP, inventory: inventory, live: strings.Replace(live, `"port":5354`, `"port":5355`, 1), wantError: "hook dns is not active"},
		{name: "different handle", arp: currentARP, inventory: inventory, live: strings.Replace(live, `"handle":42`, `"handle":43`, 1), wantError: "table identity changed"},
		{name: "foreign table", arp: currentARP, inventory: strings.Replace(inventory, "keenproxy-managed-v1", "administrator-owned", 1), live: live, wantError: "not owned by KeenProxy"},
		{name: "missing fw4", arp: currentARP, inventory: `{"nftables":[` + managed + `]}`, live: live, wantError: "is not active"},
		{name: "scope present", arp: currentARP, inventory: strings.TrimSuffix(inventory, `]}`) + `,{"table":{"family":"ip","name":"keenproxy_scope","handle":43}}]}`, live: live, wantError: "keenproxy_scope exists"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			write(t, inventoryPath, tc.inventory, 0o600)
			write(t, livePath, tc.live, 0o600)
			err := inspectNFT(t.Context(), path, tc.arp, rules, true, readTopology)
			if tc.wantError == "" {
				require.NoError(t, err, "verify-nft with synthetic live snapshot")
			} else {
				require.ErrorContains(t, err, tc.wantError, "verify-nft with synthetic live snapshot")
			}
			assertUntouched(t, path, config)
			assertAbsent(t, rules)
		})
	}

	t.Run("preflight uses current neighbor", func(t *testing.T) {
		write(t, inventoryPath, inventory, 0o600)
		require.NoError(t, inspectNFT(t.Context(), path, currentARP, rules, false, readTopology), "check-nft did not dry-run the current ARP plan")
		assertAbsent(t, rules)
	})

	t.Run("preflight without eligible ingress inspects only legacy rules", func(t *testing.T) {
		tproxyPath, bin := filepath.Join(dir, "tproxy.yaml"), t.TempDir()
		write(t, tproxyPath, config+"intercept: {mode: tproxy}\n", 0o600)
		write(t, filepath.Join(bin, "nft"), `#!/bin/sh
case "$*" in
  '-j -a list tables') exec /bin/cat "$NFT_TEST_INVENTORY" ;;
  '-c -f -') exec /bin/cat >/dev/null ;;
  *) exit 99 ;;
esac
`, 0o700)
		write(t, inventoryPath, inventory, 0o600)
		t.Setenv("PATH", bin)
		noIngress := func(*model.Config) (topology.Topology, error) {
			return topology.Topology{Ingress: topology.IngressSelection{Interfaces: []string{}}}, nil
		}
		err := inspectNFT(t.Context(), tproxyPath, currentARP, rules, false, noIngress)
		if runtime.GOOS == "linux" {
			require.NoError(t, err)
		} else {
			require.ErrorContains(t, err, "preflight TPROXY policy routing: ip rule/route are only available on Linux")
		}
		assertAbsent(t, rules)
	})

	t.Run("daemon checks exact rules", func(t *testing.T) {
		write(t, inventoryPath, inventory, 0o600)
		write(t, livePath, live, 0o600)
		accepted, err := dryRunOutput(path, installedARP, rules, false, readTopology)
		require.NoError(t, err)
		fw := netfilter.NewFirewall()
		failure := fw.Check(t.Context(), accepted.Plan)
		require.Nil(t, failure, "installed snapshot does not match the accepted plan")
		write(t, livePath, strings.Replace(live, `"right":"192.0.2.10"`, `"right":"192.0.2.20"`, 1), 0o600)
		failure = fw.Check(t.Context(), accepted.Plan)
		require.NotNil(t, failure, "daemon check of same-count source drift")
		require.Equal(t, "nft_hook_drift", failure.Reason, "daemon check of same-count source drift: %+v", failure)
		require.Equal(t, "tcp_redirect", failure.Chain, "daemon check of same-count source drift: %+v", failure)
	})
}

// nftVerifySnapshot lists active IPv4 hooks installed while the MAC was at
// 192.0.2.10. The JSON is independent of the renderer and status comparator.
func nftVerifySnapshot(table string) []string {
	objects := []string{
		table,
		`{"chain":{"family":"ip","table":"keenproxy","name":"dns","type":"nat","hook":"prerouting","prio":-99,"policy":"accept","handle":1}}`,
		`{"chain":{"family":"ip","table":"keenproxy","name":"tcp_redirect","type":"nat","hook":"prerouting","prio":-98,"policy":"accept","handle":2}}`,
		`{"chain":{"family":"ip","table":"keenproxy","name":"quic_guard","type":"filter","hook":"forward","prio":-5,"policy":"accept","handle":3}}`,
	}
	add := func(chain, expr string) {
		objects = append(objects, fmt.Sprintf(`{"rule":{"family":"ip","table":"keenproxy","chain":%q,"handle":%d,"expr":[%s]}}`, chain, len(objects), expr))
	}
	for _, chain := range []string{"dns", "tcp_redirect", "quic_guard"} {
		add(chain, `{"match":{"op":"==","left":{"ct":{"key":"direction"}},"right":"reply"}},{"return":null}`)
		add(chain, `{"match":{"op":"in","left":{"ct":{"key":"status"}},"right":"dnat"}},{"return":null}`)
	}
	const ingress = `{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"br-lan"}}`
	const client = `{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"192.0.2.10"}}`
	add("dns", ingress+`,{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":{"set":["tcp","udp"]}}},{"match":{"op":"==","left":{"payload":{"protocol":"th","field":"dport"}},"right":53}},{"redirect":{"port":5354}}`)
	add("tcp_redirect", `{"match":{"op":"==","left":{"fib":{"result":"type","flags":["daddr"]}},"right":"local"}},{"return":null}`)
	for _, bypass := range []string{
		`"addr":"0.0.0.0","len":8`, `"addr":"10.0.0.0","len":8`, `"addr":"100.64.0.0","len":10`,
		`"addr":"127.0.0.0","len":8`, `"addr":"169.254.0.0","len":16`, `"addr":"172.16.0.0","len":12`,
		`"addr":"192.168.0.0","len":16`, `"addr":"224.0.0.0","len":4`, `"addr":"240.0.0.0","len":4`,
	} {
		add("tcp_redirect", `{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":{"prefix":{`+bypass+`}}}},{"return":null}`)
	}
	add("tcp_redirect", `{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":53}},{"return":null}`)
	add("tcp_redirect", ingress+`,`+client+`,{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":"tcp"}},{"redirect":{"port":{"range":[7901,7932]}}}`)
	add("quic_guard", ingress+`,`+client+`,{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":443}},{"reject":{"type":"icmp","expr":"port-unreachable"}}`)
	return objects
}
