package netfilter

import (
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"regexp"
	"testing"
)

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
	if err != nil {
		t.Fatalf("want ordered chains without error, got %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("want ordered chains:\n%+v\ngot:\n%+v", want, got)
	}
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
		cause := errors.Unwrap(err)
		if got != nil || cause == nil || err.Error() != "openwrt_scope: invalid excluded sources: "+cause.Error() {
			t.Fatalf("want wrapped excluded IPv4 builder error and no chains, got chains=%v error=%v", got, err)
		}
		// The builder appends runtime file locations to each underlying error.
		reasons := regexp.MustCompile(` @ [^;]+`).ReplaceAllString(cause.Error(), "")
		if want := "AddPrefix(192.0.2.9/-1); AddPrefix(192.0.2.4/-1)"; reasons != want {
			t.Fatalf("want ordered builder diagnostics %q, got %q", want, reasons)
		}
	})
}

func assertScopeChainError(t *testing.T, p Plan, guardOnly bool, want string) {
	t.Helper()
	got, err := scopeChains(p, guardOnly)
	if got != nil || err == nil || err.Error() != want {
		t.Fatalf("want exact error %q and no chains, got chains=%v error=%v", want, got, err)
	}
}
