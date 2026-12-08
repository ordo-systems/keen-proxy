package daemon

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"slices"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/dnsfront"
	"github.com/ordo-systems/keen-proxy/internal/engine"
	"github.com/ordo-systems/keen-proxy/internal/fakeip"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
	"github.com/sagernet/sing-box/adapter"
)

// fakeIPState pairs the installed interception policy with its real DNS server.
// This state is immutable once published and used without the daemon mutex.
type fakeIPState struct {
	plan     netfilter.Plan
	resolver *dnsfront.Server
}

type fakeIPGenerationKey struct{}

// Keep the address book with persistent configuration rather than derived rule
// sets: /var/lib is volatile on native OpenWrt, even when /etc survives reboot.
func fakeIPDatabasePath(opt Options) string {
	if opt.ConfigPath != "" {
		return opt.ConfigPath + ".fake-ip.db"
	}
	return filepath.Join(filepath.Dir(opt.RuleSetDir), "fake-ip.db")
}

func (d *Daemon) invalidateFakeIP() {
	if d.fakeIP.Load() != nil {
		d.dnsAdmission.FenceReplies(func() { d.fakeIP.Store(nil) })
	}
}

func (d *Daemon) publishFakeIP() {
	if d.plan.FakeIP && len(d.plan.Interfaces) == 1 && d.dns != nil {
		d.fakeIP.Store(&fakeIPState{d.plan, d.dns})
	}
}

func (s *fakeIPState) eligible(peer netip.Addr) bool {
	return peer.Is4() && peer.IsGlobalUnicast() && !slices.Contains(s.plan.DNSBypassSources, peer) &&
		!slices.Contains(s.plan.Excluded, peer) && containsFakeIPPrefix(s.plan.Sources, peer)
}

func (s *fakeIPState) allowReal(addr netip.Addr) bool {
	return addr.Is4() && addr.IsGlobalUnicast() && !addr.IsPrivate() && !fakeip.Prefix.Contains(addr) &&
		!containsFakeIPPrefix(s.plan.Bypass, addr) && !containsFakeIPPrefix(s.plan.ProtectedPrefixes, addr)
}

func containsFakeIPPrefix(prefixes []netip.Prefix, addr netip.Addr) bool {
	return slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Contains(addr) })
}

func (d *Daemon) clientFakeIP(peer netip.Addr) dnsfront.FakeIPPolicy {
	state := d.fakeIP.Load()
	if state == nil || !state.eligible(peer) {
		return dnsfront.FakeIPPolicy{}
	}
	generation := d.eng.Generation()
	return dnsfront.FakeIPPolicy{
		Allocate:  func(name string) (netip.Addr, error) { return d.eng.AllocateFakeIP(generation, name) },
		AllowReal: state.allowReal,
		Current:   func() bool { return d.fakeIP.Load() == state && d.eng.Generation() == generation },
	}
}

func (d *Daemon) resolveFakeIP(ctx context.Context, generation engine.Generation, q *dns.Msg) (*dns.Msg, error) {
	state := d.fakeIP.Load()
	if state == nil || d.eng.Generation() != generation {
		return nil, errors.New("FakeIP DNS policy is not active")
	}
	ctx = context.WithValue(ctx, fakeIPGenerationKey{}, generation)
	var peer netip.AddrPort
	if meta := adapter.ContextFrom(ctx); meta != nil {
		peer = meta.Source.AddrPort()
	}
	resp, err := state.resolver.ResolveFakeIP(ctx, q, peer, state.allowReal)
	if d.fakeIP.Load() != state || d.eng.Generation() != generation {
		return nil, errors.New("FakeIP DNS policy changed during resolution")
	}
	return resp, err
}
