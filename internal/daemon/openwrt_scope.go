package daemon

import (
	"fmt"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/dnsfront"
	"github.com/ordo-systems/keen-proxy/internal/domaincache"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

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
		Upstreams:   []model.Upstream{upstream},
		Timeout:     5 * time.Second,
		Log:         d.log,
		DialContext: d.dnsDial(group.Target, group.Target),
	})
	domains := scopedDomains(group)
	cfg.Listen = s.DNSListen
	cfg.IPv4Only = true
	cfg.BindInterface = s.Ingress
	cfg.ReplyMark = s.ReplyMark
	cfg.Observe = func(name string, msg *dns.Msg, receivedAt time.Time) {
		if !matchesScopedDomain(domains, name) {
			d.observeDomain(name, msg, receivedAt)
		}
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
		return fmt.Errorf("OpenWrt scoped listener: %w", err)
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

// closeDNSLocked releases both bound inlets and their policy together.
func (d *Daemon) closeDNSLocked() {
	if d.dnsScopeResolver != nil {
		d.dnsScopeResolver.CloseIdle()
		d.dnsScopeResolver = nil
	}
	if d.dnsScoped != nil {
		d.dnsScoped.Close()
		d.dnsScoped = nil
	}
	if d.dns != nil {
		d.dns.Close()
	}
	d.dns, d.dnsPolicy = nil, nil
}
