//go:build linux

package netfilter

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
)

// TestNFTRuntimeKernel always exercises the real runtime in a fresh namespace.
func TestNFTRuntimeKernel(t *testing.T) {
	if os.Getenv("KEENPROXY_TEST_NFT_KERNEL") != "1" {
		t.Skip("requires nftables and permission to unshare a Linux network namespace")
	}
	ns, err := os.Readlink("/proc/self/ns/net")
	require.NoError(t, err)
	const parentNS = "KEENPROXY_TEST_NFT_PARENT_NS"
	if parent := os.Getenv(parentNS); parent != "" {
		actualParent, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", os.Getppid()))
		require.NoError(t, err, "cannot verify a private network namespace")
		require.Equal(t, parent, actualParent, "cannot verify a private network namespace")
		require.NotEqual(t, parent, ns, "cannot verify a private network namespace")
		testNFTRuntimePrivate(t)
		return
	}
	bin, err := os.Executable()
	require.NoError(t, err)
	cmd := exec.CommandContext(t.Context(), "unshare", "--net", "--", bin, "-test.run=^TestNFTRuntimeKernel$", "-test.v")
	cmd.Env = append(os.Environ(), parentNS+"="+ns)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "run nft runtime in private namespace:\n%s", out)
	t.Logf("%s", out)
}

func testNFTRuntimePrivate(t *testing.T) {
	t.Run("single LAN eligibility", testNFTSingleIngressTopology)
	ctx, f, run := t.Context(), NewFirewall(), ExecRunner{}
	batch := func(script string) {
		t.Helper()
		require.NoError(t, run.Run(ctx, script, "nft", "-f", "-"))
	}
	batch("create table inet fw4\ncreate table inet keenproxy\ncreate table ip keenproxy { comment \"foreign\"; }\n")
	batch(`create table ip nat
add chain ip nat PREROUTING { type nat hook prerouting priority -100; policy accept; }
add chain ip nat indirect
add chain ip nat KEENPROXY_TCP
add rule ip nat indirect goto KEENPROXY_TCP
`)
	require.NoError(t, f.CheckNFTLegacyJumps(ctx), "disconnected legacy chain counted as active")
	batch(`add rule ip nat PREROUTING tcp dport vmap { 80 : jump indirect }` + "\n")
	require.Error(t, f.CheckNFTLegacyJumps(ctx), "reachable legacy chain missed")
	batch("delete table ip nat\n")

	p := nftRendererFixture()
	p.Backend, p.BlockEncryptedDNS, p.DNSPort = model.FirewallBackendNFTables, true, 853
	require.ErrorIs(t, f.Apply(ctx, p), ErrNFTForeignTable, "foreign apply")
	require.ErrorIs(t, f.RemoveNFT(ctx), ErrNFTForeignTable, "foreign removal")
	batch("delete table ip keenproxy\n")
	require.NoError(t, f.PreflightNFT(ctx, p))
	got, err := f.NFTTablePresent(ctx)
	require.NoError(t, err, "preflight changed table presence")
	require.False(t, got, "preflight changed table presence")
	apply := func() {
		t.Helper()
		require.NoError(t, f.Apply(ctx, p))
		require.Nil(t, f.Check(ctx, p), "installed kernel rules did not verify")
	}
	apply()
	apply() // atomic replacement must not duplicate rules or chains

	redirectHandle := func(chain string, port any) uint64 {
		t.Helper()
		raw, err := run.Capture(ctx, "nft", "-j", "-a", "list", "chain", "ip", "keenproxy", chain)
		require.NoError(t, err)
		var live struct {
			NFTables []struct {
				Rule struct {
					Handle uint64
					Expr   []struct{ Redirect *struct{ Port any } }
				}
			}
		}
		require.NoError(t, json.Unmarshal(raw, &live))
		for _, entry := range live.NFTables {
			for _, expr := range entry.Rule.Expr {
				if expr.Redirect != nil && reflect.DeepEqual(expr.Redirect.Port, port) && entry.Rule.Handle != 0 {
					return entry.Rule.Handle
				}
			}
		}
		require.FailNowf(t, "missing redirect rule", "no %s redirect to %v in: %s", chain, port, raw)
		return 0
	}

	// Replace one redirect without changing the chain, rule count, or matches.
	handle := redirectHandle("dns", float64(853))
	batch(fmt.Sprintf(`replace rule ip keenproxy dns handle %d iifname "br0" meta l4proto { tcp, udp } th dport 53 redirect to :1853`+"\n", handle))
	res := f.Check(ctx, p)
	require.NotNil(t, res, "changed DNS target not detected")
	require.Equal(t, "dns", res.Chain, "changed DNS target not detected")
	require.Equal(t, "nft_hook_drift", res.Reason, "changed DNS target not detected")
	apply()

	for _, drift := range []string{"7901-7931", "7901"} {
		handle := redirectHandle("tcp_redirect", map[string]any{"range": []any{float64(7901), float64(7932)}})
		batch(fmt.Sprintf(`replace rule ip keenproxy tcp_redirect handle %d iifname "br-guest.30" ip saddr 198.51.100.10 meta l4proto tcp redirect to :%s`+"\n", handle, drift))
		res := f.Check(ctx, p)
		require.NotNil(t, res, "TCP redirect drift to %s not detected", drift)
		require.Equal(t, "tcp_redirect", res.Chain, "TCP redirect drift to %s not detected", drift)
		require.Equal(t, "nft_hook_drift", res.Reason, "TCP redirect drift to %s not detected", drift)
		t.Logf("detected TCP redirect drift to %s", drift)
		apply()
	}
	p.TCPPort = 65535
	apply()
	redirectHandle("tcp_redirect", float64(65535))
	t.Log("verified scalar TCP redirect to 65535")

	batch("create table ip keenproxy_scope { comment \"separate table\"; }\n")
	require.Error(t, f.PreflightNFT(ctx, p), "preflight accepted an existing scope table")
	_, _, err = f.NFTStatus(ctx, p)
	require.Error(t, err, "status accepted an existing scope table")
	batch("delete table inet fw4\n")
	require.NoError(t, f.Detach(ctx, Plan{Backend: model.FirewallBackendNFTables}))
	require.NoError(t, f.RemoveNFT(ctx))
	found, err := f.NFTTablePresent(ctx)
	require.NoError(t, err, "removed table present")
	require.False(t, found, "removed table present")
	_, err = run.Capture(ctx, "nft", "-j", "list", "table", "inet", "keenproxy")
	require.NoError(t, err, "foreign inet table modified")
	_, err = run.Capture(ctx, "nft", "-j", "list", "table", "ip", "keenproxy_scope")
	require.NoError(t, err, "separate scope table modified")
}

func testNFTSingleIngressTopology(t *testing.T) {
	const name = "kp-ingress0"
	cfg := &model.Config{LAN: model.LAN{Interface: name}}
	snapshot := func(backend, reason string, eligible bool) topology.Topology {
		t.Helper()
		cfg.Firewall.Backend = backend
		top, err := topology.ReadConfigTopology(cfg)
		require.NoError(t, err)
		require.NotNil(t, top.Ingress.Interfaces, "%s ingress interfaces", backend)
		if eligible {
			require.Equal(t, []string{name}, top.Ingress.Interfaces, "%s ingress", backend)
		} else {
			require.Empty(t, top.Ingress.Interfaces, "%s ingress", backend)
		}
		require.Equal(t, reason, top.Ingress.Reason(name), "%s ingress reason", backend)
		return top
	}
	snapshot(model.FirewallBackendIPTables, "interface is missing", false)
	snapshot(model.FirewallBackendNFTables, "interface is missing", false)

	link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}
	require.NoError(t, netlink.LinkAdd(link))
	require.NoError(t, netlink.LinkSetUp(link))
	snapshot(model.FirewallBackendNFTables, "no IPv4 address", false)
	snapshot(model.FirewallBackendIPTables, "no IPv4 address", false)
	require.NoError(t, netlink.AddrAdd(link, &netlink.Addr{IPNet: &net.IPNet{IP: net.IPv4(198, 51, 100, 1), Mask: net.CIDRMask(24, 32)}}))
	native := snapshot(model.FirewallBackendNFTables, "", true)
	legacy := snapshot(model.FirewallBackendIPTables, "", true)
	require.Equal(t, legacy.ProtectedPrefixes, native.ProtectedPrefixes, "native single-ingress protection")
	require.Contains(t, native.ProtectedPrefixes, netip.MustParsePrefix("198.51.100.1/32"))
}
