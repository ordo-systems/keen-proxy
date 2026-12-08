package daemon

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/dnsfront"
	"github.com/ordo-systems/keen-proxy/internal/journal"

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

// Check the policy visible to the DNS frontend while the watchdog verifies a repair.
func TestFakeIPWaitsForFirewallRepairVerification(t *testing.T) {
	d, runner := eventDaemon(t, time.Hour)
	d.dns = dnsfront.New(dnsfront.Config{})
	t.Cleanup(func() { _ = d.dns.Close() })
	peer := netip.MustParseAddr("192.168.1.2")
	d.plan.FakeIP = true
	d.plan.DNSPort = 53
	d.plan.Interfaces = []string{"lan0"}
	d.plan.Sources = []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
	probe := &fakeIPVerificationRunner{watchdogRunner: runner, duringCheck: func() {
		if d.clientFakeIP(peer).Allocate != nil {
			t.Error("DNS could issue synthetic addresses before the repair was verified")
		}
	}}
	d.opt.Firewall.Run = probe
	var event journal.FirewallEvent
	d.applyAndVerifyFirewall(t.Context(), &event)
	if !probe.checked || event.Outcome != "restored" || d.clientFakeIP(peer).Allocate == nil {
		t.Fatalf("repair did not verify and enable FakeIP: checked=%t, outcome=%q", probe.checked, event.Outcome)
	}
}

type fakeIPVerificationRunner struct {
	*watchdogRunner
	duringCheck func()
	checked     bool
}

func (r *fakeIPVerificationRunner) Run(ctx context.Context, input, name string, args ...string) error {
	if name == "iptables" && args[3] == "-C" && args[len(args)-1] == netfilter.ChainTCP && !r.missing {
		r.checked = true
		r.duringCheck()
	}
	return r.watchdogRunner.Run(ctx, input, name, args...)
}
