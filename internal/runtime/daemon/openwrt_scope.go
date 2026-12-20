package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"syscall"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/domaincache"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
)

// openWrtScopeState values reported by Status. An empty state means the applied
// configuration does not use openwrt_scope.
const (
	openWrtScopeActive      = "active"
	openWrtScopeGuarded     = "guarded"
	openWrtScopeUnavailable = "unavailable"
)

var errScopedDNSListener = errors.New("OpenWrt scoped DNS listener")

// Match only conflicts from the scoped listeners, not other core or DNS failures.
func isScopedBindConflict(err error, scope *model.OpenWrtScope) bool {
	if scope == nil || !errors.Is(err, syscall.EADDRINUSE) {
		return false
	}
	if errors.Is(err, errScopedDNSListener) {
		return true
	}
	var bindErr *engine.TCPListenerStartError
	return errors.As(err, &bindErr) && bindErr.Port == scope.TCPPort
}

// openWrtScopeProbeTimeout bounds the read-only feature probe, not a traffic test.
const openWrtScopeProbeTimeout = 2 * time.Second

// OpenWrtScopeCapability probes the fw4 table without the daemon lock.
// On known native OpenWrt, a failed probe is retryable, not proof of no support.
func (d *Daemon) OpenWrtScopeCapability(ctx context.Context) (available, retryable bool) {
	if d.opt.Firewall != nil && d.opt.Firewall.Run != nil {
		ctx, cancel := context.WithTimeout(ctx, openWrtScopeProbeTimeout)
		defer cancel()
		if d.opt.Firewall.CheckOpenWrtScopePlatform(ctx) == nil && ctx.Err() == nil {
			return true, false
		}
	}
	return false, d.opt.NativeOpenWrt
}

// openWrtScopeStateLocked derives the runtime scope state from the applied
// configuration, the current plan that firewallReady already verified, and the
// scoped DNS listener. The caller holds d.mu.
func (d *Daemon) openWrtScopeStateLocked(cfg *model.Config, firewallReady bool) string {
	if cfg == nil || cfg.OpenWrtScope == nil {
		return ""
	}
	if d.apply.rollbackPendingLocked() != nil || !firewallReady ||
		d.plan.OpenWrtScope == nil || !openWrtScopePlanMatches(d.plan.OpenWrtScope, cfg.OpenWrtScope) {
		return openWrtScopeUnavailable
	}
	if d.plan.ScopeGuardOnly {
		return openWrtScopeGuarded
	}
	if !d.openWrtScopeDNSReadyLocked(cfg.OpenWrtScope) {
		return openWrtScopeUnavailable
	}
	return openWrtScopeActive
}

// openWrtScopeDNSReadyLocked checks the listeners and the policy they were bound with.
// The caller holds d.mu and supplies a configured scope.
func (d *Daemon) openWrtScopeDNSReadyLocked(scope *model.OpenWrtScope) bool {
	return d.dns != nil && d.dnsScoped != nil && d.dnsScopeResolver != nil &&
		d.dnsPolicy != nil && d.dnsPolicy.OpenWrtScope != nil && *d.dnsPolicy.OpenWrtScope == *scope
}

// openWrtScopePlanMatches checks the plan identity without comparing compiled
// destinations, which are derived from the group.
func openWrtScopePlanMatches(p *netfilter.OpenWrtScopePlan, s *model.OpenWrtScope) bool {
	listen, err := netip.ParseAddrPort(s.DNSListen)
	return err == nil && p.Ingress == s.Ingress && p.DNSListen == listen &&
		p.TCPPort == s.TCPPort && p.ReplyMark == s.ReplyMark
}

// startScopedDNS uses the same block policy and Apply admission as the ordinary
// listener. Answers on this inlet must not populate the ordinary route cache.
func (d *Daemon) startScopedDNS(cfg dnsfront.Config) error {
	s := d.cfg.OpenWrtScope
	if s == nil {
		return nil
	}
	group := d.cfg.OpenWrtGroup() // validated before publication
	upstream, _ := model.ParseUpstream(s.DNSUpstream)
	resolver := dnsfront.New(dnsfront.Config{
		Upstreams: []model.Upstream{upstream},
		Timeout:   5 * time.Second,
		Log:       d.log,
		DialContext: d.scopedDNSDial(group.Target, func(ctx context.Context) engine.Generation {
			generation, _ := ctx.Value(dnsQueryGenerationKey{}).(engine.Generation)
			return generation
		}, nil),
	})
	domains := scopedDomains(group)
	if cfg.UDPFallback.IsValid() {
		cfg.UDPFallbackOtherListen = cfg.Listen
		if d.dns != nil {
			cfg.UDPFallbackOtherListen = d.dns.Addr()
		}
	}
	cfg.Listen = s.DNSListen
	cfg.IPv4Only = true
	cfg.BindInterface = s.Ingress
	cfg.ReplyMark = s.ReplyMark
	cfg.SnapshotQuery = d.snapshotDNSQuery
	stripOrdinaryECH := cfg.StripECH
	cfg.StripECH = func(name string) bool {
		return matchesScopedDomain(domains, name) || stripOrdinaryECH(name)
	}
	observeOrdinary := cfg.Observe
	cfg.Observe = func(name string, msg *dns.Msg, receivedAt time.Time) dnsfront.AnswerRoute {
		if matchesScopedDomain(domains, name) {
			return dnsfront.AnswerRoute{}
		}
		return observeOrdinary(name, msg, receivedAt)
	}
	cfg.SelectResolver = func(name string) *dnsfront.Server {
		if matchesScopedDomain(domains, name) {
			return resolver
		}
		return nil
	}
	server := dnsfront.New(cfg)
	if err := server.Start(); err != nil {
		server.Close()
		resolver.CloseIdle()
		return fmt.Errorf("%w: %w", errScopedDNSListener, err)
	}
	d.dnsScoped, d.dnsScopeResolver = server, resolver
	return nil
}

func scopedDomains(g *model.Group) map[string]struct{} {
	domains := make(map[string]struct{})
	for raw := range g.ActiveEntries() {
		if e, err := model.ParseEntry(raw); err == nil && e.Kind == model.EntryDomain {
			domains[e.Domain] = struct{}{}
		}
	}
	return domains
}

func matchesScopedDomain(domains map[string]struct{}, name string) bool {
	for suffix := domaincache.Normalize(name); suffix != ""; {
		if _, ok := domains[suffix]; ok {
			return true
		}
		next, end := dns.NextLabel(suffix, 0)
		if end {
			break
		}
		suffix = suffix[next:]
	}
	return false
}

// closeScopedDNSLocked leaves the ordinary listener and its admission intact.
func (d *Daemon) closeScopedDNSLocked() {
	if d.dnsScopeResolver != nil {
		d.dnsScopeResolver.CloseIdle()
		d.dnsScopeResolver = nil
	}
	if d.dnsScoped != nil {
		d.dnsScoped.Close()
		d.dnsScoped = nil
	}
}

// closeDNSLocked releases both bound inlets and their policy together.
func (d *Daemon) closeDNSLocked() {
	d.closeScopedDNSLocked()
	if d.dns != nil {
		d.dns.Close()
	}
	d.retireDNSStatus(d.dnsPolicy != nil && d.dnsPolicy.DNS.UDPFallback != "")
	d.dns, d.dnsPolicy = nil, nil
	d.dnsBoundIfIndex = 0
}
