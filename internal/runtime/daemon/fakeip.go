package daemon

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"slices"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/fakeip"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
	"github.com/sagernet/sing-box/adapter"
)

// fakeIPState pairs the installed interception policy with its real DNS server.
// This state is immutable once published and used without the daemon mutex.
type fakeIPState struct {
	plan       netfilter.Plan
	resolver   *dnsfront.Server
	generation engine.Generation
	address    func(string) (netip.Addr, bool)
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

// recoveringFakeIPDNS remains true across socket repair, dependency rebuild,
// and firewall retries; only verified interception may resume DNS.
func (d *Daemon) recoveringFakeIPDNS() bool {
	return d.plan.FakeIP && d.dnsResumeAfterFirewall
}

func (d *Daemon) fakeIPWithoutIngress() bool {
	return d.plan.FakeIP && len(d.plan.Interfaces) == 0
}

func (d *Daemon) fenceFakeIPRecoveryLocked() {
	if d.plan.FakeIP {
		d.dnsAdmission.Suspend()
		d.invalidateFakeIP()
		d.dnsResumeAfterFirewall = true
	}
}

// activateFakeIP is the last fallible runtime activation step. Call only once
// the accepted DNS sockets, policy route and verified firewall are in place.
func (d *Daemon) activateFakeIP() error {
	if !d.plan.FakeIP || d.fakeIPWithoutIngress() {
		return nil
	}
	if len(d.plan.Interfaces) != 1 || d.dns == nil ||
		d.dnsBoundIfIndex == 0 || d.dnsBoundIfIndex != d.topology.PrimaryIfIndex {
		return errors.New("FakeIP DNS listener is not bound to the current LAN device")
	}
	generation := d.eng.Generation()
	address, err := d.eng.ProvisionFakeIP(generation)
	if err != nil {
		return err
	}
	d.fakeIP.Store(&fakeIPState{d.plan, d.dns, generation, address})
	return nil
}

func (s *fakeIPState) eligible(peer netip.Addr) bool {
	// FakeIP DNS is bound to the single active LAN, so ingress exclusions
	// apply to its clients even though the DNS callback receives only an IP.
	return len(s.plan.Interfaces) == 1 && peer.Is4() && peer.IsGlobalUnicast() &&
		!slices.Contains(s.plan.DNSBypassSources, peer) && !slices.Contains(s.plan.Excluded, peer) &&
		!slices.ContainsFunc(s.plan.ExcludedIngress, func(source netfilter.IngressSource) bool {
			return source.Interface == s.plan.Interfaces[0] && source.IP == peer
		}) && containsFakeIPPrefix(s.plan.Sources, peer)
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
	return dnsfront.FakeIPPolicy{
		Address:   state.address,
		AllowReal: state.allowReal,
		Current:   func() bool { return d.fakeIP.Load() == state && d.eng.Generation() == state.generation },
	}
}

func (d *Daemon) resolveFakeIP(ctx context.Context, generation engine.Generation, q *dns.Msg) (*dns.Msg, error) {
	state := d.fakeIP.Load()
	if state == nil || state.generation != generation || d.eng.Generation() != generation {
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
