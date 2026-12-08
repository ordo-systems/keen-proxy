package daemon

import (
	"net/netip"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/netfilter"
)

func TestFakeIPEligibilityUsesInstalledSourcesAndProtectedDestinations(t *testing.T) {
	a := netip.MustParseAddr
	p := netip.MustParsePrefix
	state := fakeIPState{plan: netfilter.Plan{
		Sources:           []netip.Prefix{p("192.168.1.0/24"), p("192.168.2.12/32")},
		DNSBypassSources:  []netip.Addr{a("192.168.1.20")},
		Excluded:          []netip.Addr{a("192.168.1.30")},
		Bypass:            append(netfilter.DefaultBypass(), p("203.0.113.11/32")),
		ProtectedPrefixes: []netip.Prefix{p("192.0.2.0/24")},
	}}
	for _, pair := range []struct {
		peer     string
		eligible bool
	}{
		{"192.168.1.21", true}, {"192.168.2.12", true}, {"192.168.1.20", false}, {"192.168.1.30", false}, {"192.168.2.9", false}, {"::1", false},
	} {
		if got := state.eligible(a(pair.peer)); got != pair.eligible {
			t.Errorf("source %s eligible: %t", pair.peer, got)
		}
	}
	for _, pair := range []struct {
		addr    string
		allowed bool
	}{
		{"203.0.113.12", true}, {"203.0.113.11", false}, {"192.0.2.15", false}, {"198.18.0.1", false}, {"10.0.0.2", false}, {"::1", false},
	} {
		if got := state.allowReal(a(pair.addr)); got != pair.allowed {
			t.Errorf("real destination %s allowed: %t", pair.addr, got)
		}
	}
}
