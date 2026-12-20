//go:build linux

package netfilter

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/vishvananda/netlink"
)

// TestNFTRuntimeKernel always exercises the real runtime in a fresh namespace.
func TestNFTRuntimeKernel(t *testing.T) {
	if os.Getenv("KEENPROXY_TEST_NFT_KERNEL") != "1" {
		t.Skip("requires nftables and permission to unshare a Linux network namespace")
	}
	ns, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	const parentNS = "KEENPROXY_TEST_NFT_PARENT_NS"
	if parent := os.Getenv(parentNS); parent != "" {
		actualParent, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", os.Getppid()))
		if err != nil || actualParent != parent || ns == parent {
			t.Fatal("cannot verify a private network namespace")
		}
		testNFTRuntimePrivate(t)
		return
	}
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "unshare", "--net", "--", bin, "-test.run=^TestNFTRuntimeKernel$", "-test.v")
	cmd.Env = append(os.Environ(), parentNS+"="+ns)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run nft runtime in private namespace: %v\n%s", err, out)
	}
	t.Logf("%s", out)
}

func testNFTRuntimePrivate(t *testing.T) {
	t.Run("single LAN eligibility", testNFTSingleIngressTopology)
	ctx, f, run := t.Context(), NewFirewall(), ExecRunner{}
	batch := func(script string) {
		t.Helper()
		if err := run.Run(ctx, script, "nft", "-f", "-"); err != nil {
			t.Fatal(err)
		}
	}
	batch("create table inet fw4\ncreate table inet keenproxy\ncreate table ip keenproxy { comment \"foreign\"; }\n")
	batch(`create table ip nat
add chain ip nat PREROUTING { type nat hook prerouting priority -100; policy accept; }
add chain ip nat indirect
add chain ip nat KEENPROXY_TCP
add rule ip nat indirect goto KEENPROXY_TCP
`)
	if err := f.CheckNFTLegacyJumps(ctx); err != nil {
		t.Fatalf("disconnected legacy chain counted as active: %v", err)
	}
	batch(`add rule ip nat PREROUTING tcp dport vmap { 80 : jump indirect }` + "\n")
	if err := f.CheckNFTLegacyJumps(ctx); err == nil {
		t.Fatal("reachable legacy chain missed")
	}
	batch("delete table ip nat\n")

	p := nftRendererFixture()
	p.Backend, p.BlockEncryptedDNS, p.DNSPort = model.FirewallBackendNFTables, true, 853
	if err := f.Apply(ctx, p); !errors.Is(err, ErrNFTForeignTable) {
		t.Fatalf("foreign apply: %v", err)
	}
	if err := f.RemoveNFT(ctx); !errors.Is(err, ErrNFTForeignTable) {
		t.Fatalf("foreign removal: %v", err)
	}
	batch("delete table ip keenproxy\n")
	if err := f.PreflightNFT(ctx, p); err != nil {
		t.Fatal(err)
	}
	if got, err := f.NFTTablePresent(ctx); got || err != nil {
		t.Fatalf("preflight changed table presence: %v %v", got, err)
	}
	apply := func() {
		t.Helper()
		if err := f.Apply(ctx, p); err != nil {
			t.Fatal(err)
		}
		if res := f.Check(ctx, p); res != nil {
			t.Fatalf("installed kernel rules did not verify: %+v", res)
		}
	}
	apply()
	apply() // atomic replacement must not duplicate rules or chains

	redirectHandle := func(chain string, port any) uint64 {
		t.Helper()
		raw, err := run.Capture(ctx, "nft", "-j", "-a", "list", "chain", "ip", "keenproxy", chain)
		if err != nil {
			t.Fatal(err)
		}
		var live struct {
			NFTables []struct {
				Rule struct {
					Handle uint64
					Expr   []struct{ Redirect *struct{ Port any } }
				}
			}
		}
		if err := json.Unmarshal(raw, &live); err != nil {
			t.Fatal(err)
		}
		for _, entry := range live.NFTables {
			for _, expr := range entry.Rule.Expr {
				if expr.Redirect != nil && reflect.DeepEqual(expr.Redirect.Port, port) && entry.Rule.Handle != 0 {
					return entry.Rule.Handle
				}
			}
		}
		t.Fatalf("no %s redirect to %v in: %s", chain, port, raw)
		return 0
	}

	// Replace one redirect without changing the chain, rule count, or matches.
	handle := redirectHandle("dns", float64(853))
	batch(fmt.Sprintf(`replace rule ip keenproxy dns handle %d iifname "br0" meta l4proto { tcp, udp } th dport 53 redirect to :1853`+"\n", handle))
	if res := f.Check(ctx, p); res == nil || res.Chain != "dns" || res.Reason != "nft_hook_drift" {
		t.Fatalf("changed DNS target not detected: %+v", res)
	}
	apply()

	for _, drift := range []string{"7901-7931", "7901"} {
		handle := redirectHandle("tcp_redirect", map[string]any{"range": []any{float64(7901), float64(7932)}})
		batch(fmt.Sprintf(`replace rule ip keenproxy tcp_redirect handle %d iifname "br-guest.30" ip saddr 198.51.100.10 meta l4proto tcp redirect to :%s`+"\n", handle, drift))
		if res := f.Check(ctx, p); res == nil || res.Chain != "tcp_redirect" || res.Reason != "nft_hook_drift" {
			t.Fatalf("TCP redirect drift to %s not detected: %+v", drift, res)
		}
		t.Logf("detected TCP redirect drift to %s", drift)
		apply()
	}
	p.TCPPort = 65535
	apply()
	redirectHandle("tcp_redirect", float64(65535))
	t.Log("verified scalar TCP redirect to 65535")

	batch("create table ip keenproxy_scope { comment \"separate table\"; }\n")
	if err := f.PreflightNFT(ctx, p); err == nil {
		t.Fatal("preflight accepted an existing scope table")
	}
	if _, _, err := f.NFTStatus(ctx, p); err == nil {
		t.Fatal("status accepted an existing scope table")
	}
	batch("delete table inet fw4\n")
	if err := f.Detach(ctx, Plan{Backend: model.FirewallBackendNFTables}); err != nil {
		t.Fatal(err)
	}
	if err := f.RemoveNFT(ctx); err != nil {
		t.Fatal(err)
	}
	if found, err := f.NFTTablePresent(ctx); found || err != nil {
		t.Fatalf("removed table present: %v %v", found, err)
	}
	if _, err := run.Capture(ctx, "nft", "-j", "list", "table", "inet", "keenproxy"); err != nil {
		t.Fatalf("foreign inet table modified: %v", err)
	}
	if _, err := run.Capture(ctx, "nft", "-j", "list", "table", "ip", "keenproxy_scope"); err != nil {
		t.Fatalf("separate scope table modified: %v", err)
	}
}

func testNFTSingleIngressTopology(t *testing.T) {
	const name = "kp-ingress0"
	cfg := &model.Config{LAN: model.LAN{Interface: name}}
	snapshot := func(backend, reason string, eligible bool) topology.Topology {
		t.Helper()
		cfg.Firewall.Backend = backend
		top, err := topology.ReadConfigTopology(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if top.Ingress.Interfaces == nil || slices.Equal(top.Ingress.Interfaces, []string{name}) != eligible ||
			!eligible && len(top.Ingress.Interfaces) != 0 || top.Ingress.Reason(name) != reason {
			t.Fatalf("%s ingress = %+v, want eligible=%t and reason=%q", backend, top.Ingress, eligible, reason)
		}
		return top
	}
	snapshot(model.FirewallBackendIPTables, "interface is missing", false)
	snapshot(model.FirewallBackendNFTables, "interface is missing", false)

	link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}
	if err := netlink.LinkAdd(link); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatal(err)
	}
	snapshot(model.FirewallBackendNFTables, "no IPv4 address", false)
	snapshot(model.FirewallBackendIPTables, "no IPv4 address", false)
	if err := netlink.AddrAdd(link, &netlink.Addr{IPNet: &net.IPNet{IP: net.IPv4(198, 51, 100, 1), Mask: net.CIDRMask(24, 32)}}); err != nil {
		t.Fatal(err)
	}
	native := snapshot(model.FirewallBackendNFTables, "", true)
	legacy := snapshot(model.FirewallBackendIPTables, "", true)
	if !slices.Equal(native.ProtectedPrefixes, legacy.ProtectedPrefixes) ||
		!slices.Contains(native.ProtectedPrefixes, netip.MustParsePrefix("198.51.100.1/32")) {
		t.Fatalf("native single-ingress protection = %v, want legacy local addresses %v including 198.51.100.1/32",
			native.ProtectedPrefixes, legacy.ProtectedPrefixes)
	}
}
