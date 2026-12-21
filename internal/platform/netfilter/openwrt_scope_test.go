package netfilter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testScopePlan() Plan {
	return Plan{
		Mode: model.InterceptTProxy, Interfaces: []string{"family", "work"}, DNSPort: 15353,
		FWMark: 0x100, DNSBypassSources: []netip.Addr{netip.MustParseAddr("192.0.2.10")},
		OpenWrtScope: &OpenWrtScopePlan{
			Ingress: "work", DNSListen: netip.MustParseAddrPort("192.0.2.5:15354"), TCPPort: 18082, ReplyMark: 0x2000c,
			Destinations:    []netip.Prefix{netip.MustParsePrefix("10.77.0.80/32")},
			ExcludedSources: []netip.Prefix{netip.MustParsePrefix("192.0.2.11/32")},
		},
	}
}

type scopeTestRunner struct {
	calls, batches []string
	dump           []byte
	err            error
}

func (r *scopeTestRunner) Run(_ context.Context, stdin, name string, args ...string) error {
	r.calls = append(r.calls, name+" "+strings.Join(args, " "))
	if stdin != "" {
		r.batches = append(r.batches, stdin)
	}
	return r.err
}

func (r *scopeTestRunner) Capture(_ context.Context, name string, args ...string) ([]byte, error) {
	r.calls = append(r.calls, name+" "+strings.Join(args, " "))
	return r.dump, r.err
}

func TestOpenWrtScopeTransactions(t *testing.T) {
	r := &scopeTestRunner{}
	f := &Firewall{Run: r}
	for _, op := range []func(context.Context, Plan) error{f.InstallOpenWrtScope, f.VerifyOpenWrtScope, f.GuardOpenWrtScope} {
		require.NoError(t, op(t.Context(), Plan{}))
	}
	require.Empty(t, r.calls, "unscoped plan invoked nft")
	p := testScopePlan()
	for _, op := range []func() error{
		func() error { return f.InstallOpenWrtScope(t.Context(), p) },
		func() error { return f.InstallOpenWrtScope(t.Context(), p) },
		func() error { return f.GuardOpenWrtScope(t.Context(), p) },
		func() error { return f.RemoveOpenWrtScope(t.Context()) },
		func() error { return f.RemoveOpenWrtScope(t.Context()) },
	} {
		require.NoError(t, op())
	}
	wantCalls := []string{"nft -f -", "nft -f -", "nft -f -", "nft -f -", "nft -f -"}
	require.Equal(t, wantCalls, r.calls, "each operation must apply exactly one batch")
	require.Len(t, r.batches, len(wantCalls), "each operation must apply exactly one batch")
	const remove = "add table ip keenproxy_scope\ndelete table ip keenproxy_scope\n"
	const replace = remove + "table ip keenproxy_scope {\n"
	require.Equal(t, remove, r.batches[3], "removal did not target the dedicated table idempotently")
	require.Equal(t, remove, r.batches[4], "removal did not target the dedicated table idempotently")
	require.True(t, strings.HasPrefix(r.batches[0], replace), "replacement did not target the dedicated table idempotently: %v", r.batches[0])
	require.Equal(t, r.batches[0], r.batches[1], "replacement was not idempotent")
	require.True(t, strings.HasPrefix(r.batches[2], replace), "guard did not target the dedicated table idempotently: %v", r.batches[2])
	const dns = `iifname "work" ip saddr != { 192.0.2.10 } meta l4proto { tcp, udp } th dport 53`
	const app = `iifname "work" ip saddr != { 192.0.2.11/32 } ip daddr { 10.77.0.80/32 } tcp dport != 53 fib daddr type unicast`
	full := r.batches[0]
	for _, want := range []string{
		"hook prerouting priority -300; policy accept;", dns + " ct zone set 12", app + " ct zone set 12",
		"hook output priority -300; policy accept;", "meta mark 0x2000c ip saddr 192.0.2.5 meta l4proto { tcp, udp } th sport 15354 ct zone set 12",
		"meta mark 0x2000c ip saddr { 10.77.0.80/32 } tcp sport != 53 ct zone set 12",
		app + " ct zone 12 ct direction original tproxy to 127.0.0.1:18082 meta mark set meta mark | 0x100 accept",
		"type nat hook prerouting priority -105; policy accept;", dns + " ct zone 12 dnat to 192.0.2.5:15354",
		"ct zone 12 ct direction original ct status dnat ip daddr 192.0.2.5 meta l4proto { tcp, udp } th dport 15354 ct original proto-dst 53 return",
		"ip daddr 192.0.2.5 meta l4proto { tcp, udp } th dport 15354 drop", `iifname "work" fib daddr type local tcp dport 18082 drop`,
		"hook forward priority -5; policy accept;", "ct original ip daddr { 10.77.0.80/32 } ct original proto-dst != 53 drop",
	} {
		assert.Contains(t, full, want, "missing scoped rule")
	}
	guard := r.batches[2]
	for _, want := range []string{dns + " drop", app + " drop", "th dport 15354 drop", `iifname "work" fib daddr type local tcp dport 18082 drop`} {
		assert.Contains(t, guard, want, "missing fallback rule")
	}
	for _, unwanted := range []string{"tproxy", "dnat", "ct zone", "hook output"} {
		assert.NotContains(t, guard, unwanted, "guard still intercepts with %q", unwanted)
	}
}

func TestOpenWrtScopeRejectsUnsafePlan(t *testing.T) {
	for _, mutate := range []func(*Plan){
		func(p *Plan) { p.OpenWrtScope.ReplyMark = 0x20000 },
		func(p *Plan) { p.OpenWrtScope.DNSListen = netip.MustParseAddrPort("192.0.2.5:53") },
		func(p *Plan) { p.OpenWrtScope.TCPPort = 53 },
		func(p *Plan) { p.OpenWrtScope.Destinations = []netip.Prefix{netip.MustParsePrefix("172.0.0.0/8")} },
	} {
		p := testScopePlan()
		mutate(&p)
		r := &scopeTestRunner{}
		f := &Firewall{Run: r}
		for _, apply := range []func(context.Context, Plan) error{f.InstallOpenWrtScope, f.GuardOpenWrtScope} {
			assert.Error(t, apply(t.Context(), p), "unsafe plan did not fail before applying")
			assert.Empty(t, r.calls, "unsafe plan applied commands")
		}
	}
}

func TestOpenWrtScopeGuardAllowsProtectedOverlap(t *testing.T) {
	p := testScopePlan()
	p.ProtectedPrefixes = []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")}
	r := &scopeTestRunner{}
	f := &Firewall{Run: r}
	require.ErrorContains(t, f.InstallOpenWrtScope(t.Context(), p), "overlaps protected prefix", "active scope accepted overlapping prefix")
	require.Empty(t, r.calls, "active scope accepted overlapping prefix")
	require.NoError(t, f.GuardOpenWrtScope(t.Context(), p))
	const drop = `iifname "work" ip saddr != { 192.0.2.11/32 } ip daddr { 10.77.0.80/32 } tcp dport != 53 fib daddr type unicast drop`
	require.Len(t, r.batches, 1, "guard did not keep fencing the overlapping destination")
	require.Contains(t, r.batches[0], drop, "guard did not keep fencing the overlapping destination")
}

func TestVerifyOpenWrtScope(t *testing.T) {
	p := testScopePlan()
	chains, err := scopeChains(p, false)
	require.NoError(t, err)
	type object = map[string]any
	var good []object
	good = append(good, object{"metainfo": object{"json_schema_version": 1}}, object{"table": object{"family": "ip", "name": scopeTable}})
	for _, c := range chains {
		good = append(good, object{"chain": object{"family": "ip", "table": scopeTable, "name": c.name,
			"hook": c.hook, "type": c.kind, "prio": c.priority, "policy": "accept"}})
		for _, rule := range c.rules {
			good = append(good, object{"rule": object{"family": "ip", "table": scopeTable, "chain": c.name,
				"comment": scopeRuleID(rule), "expr": []object{{"match": object{}}}}})
		}
	}
	nftErr := errors.New("fw4 unavailable")
	for _, tt := range []struct {
		name string
		dump []object
		err  error
	}{
		{name: "full", dump: good},
		{name: "missing table", dump: good[:1]},
		{name: "missing chain", dump: slices.Delete(slices.Clone(good), 2, 3)},
		{name: "missing rule", dump: slices.Clone(good[:len(good)-1])},
		{name: "out of order", dump: slices.Replace(slices.Clone(good), 3, 5, good[4], good[3])},
		{name: "fw4 failure", dump: good, err: nftErr},
	} {
		t.Run(tt.name, func(t *testing.T) {
			raw, err := json.Marshal(object{"nftables": tt.dump})
			require.NoError(t, err)
			r := &scopeTestRunner{dump: raw, err: tt.err}
			f := &Firewall{Run: r}
			err = f.VerifyOpenWrtScope(t.Context(), p)
			if tt.name == "full" {
				require.NoError(t, err)
			} else if tt.err != nil {
				require.ErrorIs(t, err, tt.err)
			} else {
				require.Error(t, err)
			}
			want := []string{"nft list table inet fw4"}
			if tt.err == nil {
				want = append(want, "nft -j list table ip keenproxy_scope")
			}
			require.Equal(t, want, r.calls, "unexpected verification commands")
			require.Empty(t, r.batches, "verification must be read-only")
		})
	}
}

func TestOpenWrtScopeLegacyFallback(t *testing.T) {
	p := testScopePlan()
	p.Bypass = DefaultBypass()
	p.BlockEncryptedDNS = true
	p.TCPPort = 18081
	p.Sources = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	raw := p.Render()
	for _, proto := range []string{"tcp", "udp"} {
		require.NotContains(t, raw, "-A "+ChainDNS+" -i work ", "legacy DNS redirect did not exclude just scoped ingress")
		require.Contains(t, raw, "-A "+ChainDNS+" -i family -p "+proto+" -m "+proto+" --dport 53 -j REDIRECT", "legacy DNS redirect did not exclude just scoped ingress")
		prefix := "-A " + ChainDNSGuard + " -i work "
		bypass := prefix + "-s 192.0.2.10/32 -p " + proto + " --dport 53 -j RETURN"
		reject := prefix + "-p " + proto + " --dport 53 -j REJECT"
		require.Contains(t, raw, reject, "legacy scope DNS guard is missing")
		bypassIdx := strings.Index(raw, bypass)
		rejectIdx := strings.Index(raw, reject)
		require.GreaterOrEqual(t, bypassIdx, 0, "legacy scope DNS guard bypass is missing:\n%s", raw)
		require.LessOrEqual(t, bypassIdx, rejectIdx, "legacy scope DNS guard is out of order:\n%s", raw)
		require.Contains(t, raw, prefix+"-p "+proto+" -d 192.0.2.5 --dport 15354 -m conntrack --ctdir ORIGINAL --ctorigdstport 53 --ctstate DNAT -j RETURN", "legacy scope DNS guard DNAT return is missing")
	}
	const tcpDNS = "-A " + ChainTCP + " -p tcp -m tcp --dport 53 -j RETURN"
	const appBypass = "-A " + ChainQUIC + " -i work -s 192.0.2.11/32 -p tcp -j RETURN"
	const forwardDrop = "-A " + ChainQUIC + " -i work -p tcp -m conntrack --ctdir ORIGINAL --ctorigdst 10.77.0.80/32 ! --ctorigdstport 53 -j DROP"
	require.Contains(t, raw, tcpDNS, "legacy TCP fallback missing")
	require.Contains(t, raw, forwardDrop, "legacy TCP fallback missing")
	appBypassIdx := strings.Index(raw, appBypass)
	forwardDropIdx := strings.Index(raw, forwardDrop)
	require.GreaterOrEqual(t, appBypassIdx, 0, "legacy TCP fallback bypass missing:\n%s", raw)
	require.LessOrEqual(t, appBypassIdx, forwardDropIdx, "legacy TCP fallback out of order:\n%s", raw)
	require.Equal(t, strings.Count(raw, " -i ")+2, p.InterfaceRuleCount(), "firewall rule count")
}

func TestOpenWrtScopeLegacyDNSListenerGuard(t *testing.T) {
	const originalDNAT = " -m conntrack --ctdir ORIGINAL --ctorigdstport 53 --ctstate DNAT"
	for _, tc := range []struct {
		name                 string
		dnsPort, scopePort   uint16
		encrypted, guardOnly bool
	}{
		{"encrypted DNS allowed", 15353, 15354, false, false},
		{"scope guard only", 15353, 15354, false, true},
		{"scoped listener on 853", 15353, 853, true, false},
		{"ordinary listener on 853", 853, 15354, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := testScopePlan()
			p.DNSPort, p.BlockEncryptedDNS, p.ScopeGuardOnly = tc.dnsPort, tc.encrypted, tc.guardOnly
			addr := p.OpenWrtScope.DNSListen.Addr()
			p.OpenWrtScope.DNSListen = netip.AddrPortFrom(addr, tc.scopePort)
			require.Contains(t, p.Jumps(), Jump{"filter", "INPUT", ChainDNSGuard}, "DNS guard must run in INPUT")
			raw := p.Render()
			for _, proto := range []string{"udp", "tcp"} {
				listener := fmt.Sprintf("-p %s -d %s --dport %d", proto, addr, tc.scopePort)
				reject := strings.Index(raw, "-A "+ChainDNSGuard+" "+listener+" -j REJECT\n")
				require.GreaterOrEqual(t, reject, 0, "missing reject for direct %s to the scoped DNS listener:\n%s", proto, raw)
				allow := strings.Index(raw, "-A "+ChainDNSGuard+" -i work "+listener+originalDNAT+" -j RETURN\n")
				if tc.guardOnly {
					assert.Negative(t, allow, "scoped DNS DNAT exception must be absent in guard-only mode:\n%s", raw)
				} else {
					assert.GreaterOrEqual(t, allow, 0, "scoped DNS DNAT exception is missing:\n%s", raw)
					assert.LessOrEqual(t, allow, reject, "scoped DNS DNAT exception is out of order:\n%s", raw)
				}
				if tc.encrypted && tc.scopePort == 853 {
					encrypted := strings.Index(raw, "-A "+ChainDNSGuard+" -i work -p "+proto+" --dport 853 -j REJECT\n")
					assert.GreaterOrEqual(t, encrypted, reject, "scoped listener must be handled before the general port 853 reject:\n%s", raw)
				}
				if tc.encrypted && tc.dnsPort == 853 {
					ordinary := " -i family -p " + proto + " --dport 853"
					legacyAllow := strings.Index(raw, "-A "+ChainDNSGuard+ordinary+originalDNAT+" -j RETURN\n")
					legacyReject := strings.Index(raw, "-A "+ChainDNSGuard+ordinary+" -j REJECT\n")
					assert.GreaterOrEqual(t, legacyAllow, reject, "ordinary port 853 DNAT exception order changed:\n%s", raw)
					assert.GreaterOrEqual(t, legacyReject, legacyAllow, "ordinary port 853 reject order changed:\n%s", raw)
					assert.Contains(t, raw, "-A "+ChainQUIC+ordinary+originalDNAT+" -j REJECT\n", "ordinary port 853 forwarding reject changed")
				}
			}
			require.Equal(t, strings.Count(raw, " -i ")+2, p.InterfaceRuleCount(), "firewall rule count")
		})
	}
}

func TestScopeChainsExactRules(t *testing.T) {
	p := testScopePlan()
	p.FWMark = 0x1000c // A partial overlap with the reply mark is allowed.
	p.DNSBypassSources = []netip.Addr{
		netip.MustParseAddr("192.0.2.19"), netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("192.0.2.19"),
	}
	p.OpenWrtScope.Destinations = []netip.Prefix{
		netip.MustParsePrefix("192.168.9.9/16"),
		netip.MustParsePrefix("10.77.1.9/24"),
		netip.MustParsePrefix("172.31.0.9/12"),
		netip.MustParsePrefix("10.77.0.9/24"),
		netip.MustParsePrefix("10.77.1.0/25"),
	}
	p.OpenWrtScope.ExcludedSources = []netip.Prefix{
		netip.MustParsePrefix("198.51.100.33/32"),
		netip.MustParsePrefix("192.0.2.21/32"),
		netip.MustParsePrefix("192.0.2.20/32"),
	}
	const (
		dns = `iifname "work" ip saddr != { 192.0.2.19, 192.0.2.10, 192.0.2.19 } meta l4proto { tcp, udp } th dport 53`
		app = `iifname "work" ip saddr != { 192.0.2.20/31, 198.51.100.33/32 } ip daddr { 10.77.0.0/23, 172.16.0.0/12, 192.168.0.0/16 } tcp dport != 53 fib daddr type unicast`
	)
	t.Run("active", func(t *testing.T) {
		p := p
		p.ScopeGuardOnly = true // The argument, not the Plan flag, selects the mode.
		assertScopeChains(t, p, false, []scopeChain{
			{"ingress", "filter", "prerouting", -300, []string{dns + " ct zone set 12", app + " ct zone set 12"}},
			{"output", "filter", "output", -300, []string{
				"meta mark 0x2000c ip saddr 192.0.2.5 meta l4proto { tcp, udp } th sport 15354 ct zone set 12",
				"meta mark 0x2000c ip saddr { 10.77.0.0/23, 172.16.0.0/12, 192.168.0.0/16 } tcp sport != 53 ct zone set 12",
			}},
			{"proxy_tcp", "filter", "prerouting", -150, []string{
				app + " ct zone 12 ct direction original tproxy to 127.0.0.1:18082 meta mark set meta mark | 0x1000c accept",
			}},
			{"dns", "nat", "prerouting", -105, []string{dns + " ct zone 12 dnat to 192.0.2.5:15354"}},
			{"input", "filter", "input", -5, []string{
				`iifname "work" ip saddr != { 192.0.2.19, 192.0.2.10, 192.0.2.19 } ct zone 12 ct direction original ct status dnat ip daddr 192.0.2.5 meta l4proto { tcp, udp } th dport 15354 ct original proto-dst 53 return`,
				`iifname "work" ip saddr != { 192.0.2.19, 192.0.2.10, 192.0.2.19 } ct zone 12 ct direction original meta l4proto { tcp, udp } ct original proto-dst 53 drop`,
				"ip daddr 192.0.2.5 meta l4proto { tcp, udp } th dport 15354 drop",
				`iifname "work" fib daddr type local tcp dport 18082 drop`,
			}},
			{"forward", "filter", "forward", -5, []string{
				`iifname "work" ip saddr != { 192.0.2.19, 192.0.2.10, 192.0.2.19 } ct zone 12 ct direction original meta l4proto { tcp, udp } ct original proto-dst 53 drop`,
				`iifname "work" ip saddr != { 192.0.2.20/31, 198.51.100.33/32 } ct zone 12 ct direction original meta l4proto tcp ct original ip daddr { 10.77.0.0/23, 172.16.0.0/12, 192.168.0.0/16 } ct original proto-dst != 53 drop`,
			}},
		})
	})
	t.Run("guard with protected overlap", func(t *testing.T) {
		p := p
		p.ProtectedPrefixes = []netip.Prefix{netip.MustParsePrefix("10.77.0.0/16")}
		assertScopeChains(t, p, true, []scopeChain{
			{"ingress", "filter", "prerouting", -300, []string{dns + " drop", app + " drop"}},
			{"input", "filter", "input", -5, []string{
				"ip daddr 192.0.2.5 meta l4proto { tcp, udp } th dport 15354 drop",
				`iifname "work" fib daddr type local tcp dport 18082 drop`,
			}},
		})
	})
	t.Run("no bypasses", func(t *testing.T) {
		p := testScopePlan()
		p.FWMark = 1
		p.OpenWrtScope.Ingress = "123456789012345"
		p.OpenWrtScope.Destinations = []netip.Prefix{netip.MustParsePrefix("10.1.2.3/8")}
		p.OpenWrtScope.ExcludedSources = nil
		p.DNSBypassSources = nil
		assertScopeChains(t, p, true, []scopeChain{
			{"ingress", "filter", "prerouting", -300, []string{
				`iifname "123456789012345" meta l4proto { tcp, udp } th dport 53 drop`,
				`iifname "123456789012345" ip daddr { 10.0.0.0/8 } tcp dport != 53 fib daddr type unicast drop`,
			}},
			{"input", "filter", "input", -5, []string{
				"ip daddr 192.0.2.5 meta l4proto { tcp, udp } th dport 15354 drop",
				`iifname "123456789012345" fib daddr type local tcp dport 18082 drop`,
			}},
		})
	})
}

func assertScopeChains(t *testing.T, p Plan, guardOnly bool, want []scopeChain) {
	t.Helper()
	got, err := scopeChains(p, guardOnly)
	require.NoError(t, err, "want ordered chains without error")
	require.Equal(t, want, got, "want ordered chains")
}

func TestScopeChainsExactErrors(t *testing.T) {
	const inputs = "invalid openwrt_scope firewall inputs"
	const noDestinations = "openwrt_scope: no valid private IPv4 destinations"
	badPrefix := netip.PrefixFrom(netip.MustParseAddr("192.0.2.9"), 33)
	destinations := func(raw ...string) func(*Plan) {
		return func(p *Plan) {
			p.OpenWrtScope.Destinations = nil
			for _, prefix := range raw {
				p.OpenWrtScope.Destinations = append(p.OpenWrtScope.Destinations, netip.MustParsePrefix(prefix))
			}
		}
	}
	tests := []struct {
		name string
		edit func(*Plan)
		want string
	}{
		{"empty ingress", func(p *Plan) { p.OpenWrtScope.Ingress = "" }, inputs},
		{"long ingress", func(p *Plan) { p.OpenWrtScope.Ingress = "1234567890123456" }, inputs},
		{"loopback ingress", func(p *Plan) { p.OpenWrtScope.Ingress = "lo" }, inputs},
		{"wildcard ingress", func(p *Plan) { p.OpenWrtScope.Ingress = "br*" }, inputs},
		{"backslash ingress", func(p *Plan) { p.OpenWrtScope.Ingress = `br\w` }, inputs},
		{"quote ingress", func(p *Plan) { p.OpenWrtScope.Ingress = `br"w` }, inputs},
		{"IPv6 listener", func(p *Plan) { p.OpenWrtScope.DNSListen = netip.MustParseAddrPort("[2001:db8::1]:15354") }, inputs},
		{"loopback listener", func(p *Plan) { p.OpenWrtScope.DNSListen = netip.MustParseAddrPort("127.0.0.1:15354") }, inputs},
		{"zero DNS port", func(p *Plan) { p.OpenWrtScope.DNSListen = netip.MustParseAddrPort("192.0.2.5:0") }, inputs},
		{"reserved DNS port", func(p *Plan) { p.OpenWrtScope.DNSListen = netip.MustParseAddrPort("192.0.2.5:53") }, inputs},
		{"zero TCP port", func(p *Plan) { p.OpenWrtScope.TCPPort = 0 }, inputs},
		{"reserved TCP port", func(p *Plan) { p.OpenWrtScope.TCPPort = 53 }, inputs},
		{"shared listener port", func(p *Plan) { p.OpenWrtScope.TCPPort = 15354 }, inputs},
		{"zero zone", func(p *Plan) { p.OpenWrtScope.ReplyMark = 0x20000 }, inputs},
		{"zero firewall mark", func(p *Plan) { p.FWMark = 0 }, inputs},
		{"reply mark contains firewall mark", func(p *Plan) { p.OpenWrtScope.ReplyMark = 0x2010c }, inputs},
		{"invalid prefix", func(p *Plan) { p.OpenWrtScope.Destinations = []netip.Prefix{badPrefix} }, "openwrt_scope: destination invalid Prefix is not a private IPv4 prefix"},
		{"IPv6 destination", destinations("fd00::/8"), "openwrt_scope: destination fd00::/8 is not a private IPv4 prefix"},
		{"mapped IPv6 destination", destinations("::ffff:10.9.0.0/112"), "openwrt_scope: destination ::ffff:10.9.0.0/112 is not a private IPv4 prefix"},
		{"public destination", destinations("10.0.0.0/8", "203.0.113.1/24"), "openwrt_scope: destination 203.0.113.1/24 is not a private IPv4 prefix"},
		{"10 supernet", destinations("10.1.2.3/7"), "openwrt_scope: destination 10.1.2.3/7 is not a private IPv4 prefix"},
		{"172 supernet", destinations("172.16.1.2/11"), "openwrt_scope: destination 172.16.1.2/11 is not a private IPv4 prefix"},
		{"192 supernet", destinations("192.168.1.2/15"), "openwrt_scope: destination 192.168.1.2/15 is not a private IPv4 prefix"},
		{"no destinations", destinations(), noDestinations},
		{"bad source before missing destinations", func(p *Plan) {
			destinations()(p)
			p.OpenWrtScope.ExcludedSources = []netip.Prefix{badPrefix, netip.MustParsePrefix("2001:db8::/32")}
		}, "openwrt_scope: invalid excluded IPv4 source 2001:db8::/32"},
		{"missing destinations before malformed IPv4 source", func(p *Plan) {
			destinations()(p)
			p.OpenWrtScope.ExcludedSources = []netip.Prefix{badPrefix}
		}, noDestinations},
	}
	for _, tt := range tests {
		for _, guardOnly := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/guard=%t", tt.name, guardOnly), func(t *testing.T) {
				p := testScopePlan()
				tt.edit(&p)
				assertScopeChainError(t, p, guardOnly, tt.want)
			})
		}
	}
	t.Run("first protected pair before later invalid inputs", func(t *testing.T) {
		p := testScopePlan()
		destinations("10.77.1.50/24", "10.77.2.0/24", "203.0.113.1/24")(&p)
		p.ProtectedPrefixes = []netip.Prefix{
			netip.MustParsePrefix("10.77.2.0/25"), netip.MustParsePrefix("10.77.1.128/25"), netip.MustParsePrefix("10.77.1.0/25"),
		}
		p.OpenWrtScope.ExcludedSources = []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")}
		assertScopeChainError(t, p, false, "openwrt_scope: destination 10.77.1.50/24 overlaps protected prefix 10.77.1.128/25")
		assertScopeChainError(t, p, true, "openwrt_scope: destination 203.0.113.1/24 is not a private IPv4 prefix")
		p.OpenWrtScope.TCPPort = 0
		assertScopeChainError(t, p, false, inputs)
	})
	t.Run("wrapped IPv4 prefix builder error", func(t *testing.T) {
		p := testScopePlan()
		p.OpenWrtScope.ExcludedSources = []netip.Prefix{
			badPrefix, netip.PrefixFrom(netip.MustParseAddr("192.0.2.4"), -1),
		}
		got, err := scopeChains(p, false)
		require.Nil(t, got)
		require.Error(t, err)
		cause := errors.Unwrap(err)
		require.NotNil(t, cause)
		require.EqualError(t, err, "openwrt_scope: invalid excluded sources: "+cause.Error())
		// The builder appends runtime file locations to each underlying error.
		reasons := regexp.MustCompile(` @ [^;]+`).ReplaceAllString(cause.Error(), "")
		require.Equal(t, "AddPrefix(192.0.2.9/-1); AddPrefix(192.0.2.4/-1)", reasons, "want ordered builder diagnostics")
	})
}

func assertScopeChainError(t *testing.T, p Plan, guardOnly bool, want string) {
	t.Helper()
	got, err := scopeChains(p, guardOnly)
	require.Nil(t, got)
	require.EqualError(t, err, want)
}

func TestVerifyScopeTableDiagnostics(t *testing.T) {
	want := []scopeChain{
		{name: "alpha", kind: "filter", hook: "prerouting", priority: -300, rules: []string{"drop", "accept"}},
		{name: "beta", kind: "nat", hook: "output", priority: -105, rules: []string{"accept"}},
	}

	const (
		table = `{"table":{"family":"ip","name":"keenproxy_scope"}}`
		alpha = `{"chain":{"family":"ip","table":"keenproxy_scope","name":"alpha","type":"filter","hook":"prerouting","prio":-300,"policy":"accept"}}`
		beta  = `{"chain":{"family":"ip","table":"keenproxy_scope","name":"beta","type":"nat","hook":"output","prio":-105,"policy":"accept"}}`
		drop  = `"keenproxy:d90ee9ccf6bea1d2942a7b21319338198dec2a746f8a0d0771621f00da2e0864"`
		allow = `"keenproxy:c125d0397b605657bc89340953f5f2897a7e00a9b7d3474fa53720c8ccbbb3e3"`

		alphaDrop  = `{"rule":{"family":"ip","table":"keenproxy_scope","chain":"alpha","expr":[{"drop":null}],"comment":` + drop + `}}`
		alphaAllow = `{"rule":{"family":"ip","table":"keenproxy_scope","chain":"alpha","expr":[{"accept":null}],"comment":` + allow + `}}`
		betaAllow  = `{"rule":{"family":"ip","table":"keenproxy_scope","chain":"beta","expr":[{"accept":null}],"comment":` + allow + `}}`

		incomplete = "nft table ip keenproxy_scope is missing or incomplete"
		alphaHook  = "nft chain alpha is missing or has the wrong hook"
		betaHook   = "nft chain beta is missing or has the wrong hook"
		alphaRules = "nft chain alpha is missing required rules"
		betaRules  = "nft chain beta is missing required rules"
		alphaFirst = "nft chain alpha has a stale or unexpected rule at position 1"
		alphaNext  = "nft chain alpha has a stale or unexpected rule at position 2"
	)
	dump := func(objects ...string) string { return `{"nftables":[` + strings.Join(objects, ",") + `]}` }
	merge := func(first, second string) string {
		return strings.TrimSuffix(first, "}") + "," + strings.TrimPrefix(second, "{")
	}
	// Dump order differs from plan order, and rule order only matters within a chain.
	good := dump(table, beta, alpha, alphaDrop, betaAllow, alphaAllow)
	change := func(old, next string) string { return strings.Replace(good, old, next, 1) }
	badAlpha := strings.Replace(alpha, `"policy":"accept"`, `"policy":"drop"`, 1)
	badBeta := strings.Replace(beta, `"hook":"output"`, `"hook":"input"`, 1)
	staleDrop := strings.Replace(alphaDrop, drop, `"old-drop"`, 1)
	staleAllow := strings.Replace(alphaAllow, allow, `"old-accept"`, 1)

	for _, tc := range []struct {
		name, raw, message string
	}{
		{"valid interleaved rules", good, ""},
		{"syntax", `{"nftables":[`, "decode nft table: unexpected end of JSON input"},
		{"wrong priority JSON type", change(`"prio":-300`, `"prio":"-300"`),
			"decode nft table: json: cannot unmarshal string into Go struct field .nftables.2.chain.prio of type int"},
		{"missing table before wrong hook", dump(beta, badAlpha, alphaDrop, betaAllow, alphaAllow), incomplete},
		{"wrong table name", change(table, `{"table":{"family":"ip","name":"other","table":"keenproxy_scope"}}`), incomplete},
		{"wrong table family", change(table, strings.Replace(table, `"ip"`, `"inet"`, 1)), incomplete},
		{"chain missing before examining hooks", dump(table, badAlpha, alphaDrop, betaAllow, alphaAllow), incomplete},
		{"chain from foreign family", change(alpha, strings.Replace(alpha, `"ip"`, `"ip6"`, 1)), incomplete},
		{"chain from foreign table", change(alpha, strings.Replace(alpha, `"keenproxy_scope"`, `"other"`, 1)), incomplete},
		{"extra chain", change(beta, beta+`,`+strings.Replace(beta, `"beta"`, `"extra"`, 1)), incomplete},
		{"same chain count but wrong name", change(alpha, strings.Replace(alpha, `"alpha"`, `"extra"`, 1)), alphaHook},
		{"wrong chain type", change(`"type":"filter"`, `"type":"nat"`), alphaHook},
		{"wrong chain hook", change(`"hook":"prerouting"`, `"hook":"input"`), alphaHook},
		{"wrong chain priority", change(`"prio":-300`, `"prio":-299`), alphaHook},
		{"wrong chain policy", change(alpha, badAlpha), alphaHook},
		{"last matching chain wins", change(alpha, badAlpha+`,`+alpha), ""},
		{"last matching chain can invalidate", change(alpha, alpha+`,`+badAlpha), alphaHook},
		{"missing rule bucket before wrong hook", dump(table, beta, badAlpha, alphaDrop, alphaAllow), incomplete},
		{"rule from foreign family", change(betaAllow, strings.Replace(betaAllow, `"ip"`, `"ip6"`, 1)), incomplete},
		{"rule from foreign table", change(betaAllow, strings.Replace(betaAllow, `"keenproxy_scope"`, `"other"`, 1)), incomplete},
		{"missing rule expression", change(`,"expr":[{"accept":null}]`, ""), incomplete},
		{"empty rule expression", change(`"expr":[{"accept":null}]`, `"expr":[]`), incomplete},
		{"extra rule bucket", change(betaAllow, betaAllow+`,`+strings.Replace(betaAllow, `"beta"`, `"extra"`, 1)), incomplete},
		{"same rule bucket count but wrong name", change(betaAllow, strings.Replace(betaAllow, `"beta"`, `"extra"`, 1)), betaRules},
		{"too few rules", dump(table, beta, alpha, alphaDrop, betaAllow), alphaRules},
		{"too many rules", change(alphaAllow, alphaAllow+`,`+alphaAllow), alphaRules},
		{"hook before rule count in the same chain", dump(table, beta, badAlpha, alphaDrop, betaAllow), alphaHook},
		{"rule count before checking comments", dump(table, beta, alpha, staleDrop, betaAllow), alphaRules},
		{"stale first rule", change(alphaDrop, staleDrop), alphaFirst},
		{"stale second rule", change(alphaAllow, staleAllow), alphaNext},
		{"swapped rules", dump(table, beta, alpha, alphaAllow, betaAllow, alphaDrop), alphaFirst},
		{"first stale rule wins", dump(table, beta, alpha, staleDrop, betaAllow, staleAllow), alphaFirst},
		{"prior chain rule drift before later hook error", dump(table, badBeta, alpha, alphaDrop, betaAllow, staleAllow), alphaNext},
		{"later hook error when prior chain is valid", change(beta, badBeta), betaHook},
		{"ignore unrelated objects",
			dump(`{"metainfo":{"json_schema_version":1}}`, table, table, beta, alpha, alphaDrop, betaAllow, alphaAllow,
				`{"set":{"family":"ip","table":"keenproxy_scope","name":"ignored"}}`,
				strings.Replace(badAlpha, `"ip"`, `"inet"`, 1), strings.Replace(badAlpha, `"keenproxy_scope"`, `"other"`, 1),
				strings.Replace(staleDrop, `"ip"`, `"inet"`, 1), strings.Replace(staleDrop, `"keenproxy_scope"`, `"other"`, 1),
				strings.Replace(staleDrop, `"expr":[{"drop":null}]`, `"expr":null`, 1)), ""},
		{"match table before chain, and chain before rule",
			dump(beta, merge(alpha, staleDrop), alphaDrop, betaAllow, alphaAllow, merge(table, badAlpha)), ""},
		{"nonmatching table does not hide matching chain",
			change(alpha, merge(`{"table":{"family":"inet","name":"keenproxy_scope"}}`, alpha)), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := verifyScopeTable([]byte(tc.raw), want)
			if tc.message == "" {
				require.NoError(t, got)
			} else {
				require.EqualError(t, got, tc.message)
			}
		})
	}
}
