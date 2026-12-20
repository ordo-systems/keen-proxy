package daemon

import (
	"slices"
	"sort"
	"strings"

	"github.com/ordo-systems/keen-proxy/internal/domain/domaincache"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
)

// domainConflicts identifies cached IPs shared by distinct group rule-sets.
func domainConflicts(cfg *model.Config, records []domaincache.Record) map[string][]string {
	out := map[string][]string{}
	if cfg == nil {
		return out
	}
	groups := map[string]map[string]bool{}
	scoped := cfg.OpenWrtGroup()
	for i, g := range cfg.Groups {
		if g.Disabled || &cfg.Groups[i] == scoped || g.IsGeo() || len(g.UDPPorts) != 0 || g.Target == model.TargetBlock {
			continue
		}
		addDomainConflictClaims(g, records, groups, out)
	}
	for ip := range out {
		if len(groups[ip]) < 2 {
			delete(out, ip)
		}
	}
	return out
}

// addDomainConflictClaims keeps tag identity separate from ordered display labels.
func addDomainConflictClaims(g model.Group, records []domaincache.Record, groups map[string]map[string]bool, labels map[string][]string) {
	m := compile.NewDomainMatcher(&model.Config{Groups: []model.Group{g}})
	for _, r := range records {
		if !m.Match(r.Name) {
			continue
		}
		for _, a := range r.Addresses {
			if groups[a.IP] == nil {
				groups[a.IP] = map[string]bool{}
			}
			groups[a.IP][compile.DomainTag(g)] = true
			labels[a.IP] = appendUnique(labels[a.IP], g.Name+" · "+r.Name)
		}
	}
}

func appendUnique(ss []string, s string) []string {
	for _, x := range ss {
		if x == s {
			return ss
		}
	}
	return append(ss, s)
}

// dnsRouteNote explains potential DNS-derived routing for connection journal entries.
func dnsRouteNote(cfg *model.Config, records []domaincache.Record, raw, ip string) string {
	if cfg == nil || !strings.Contains(raw, "dns-") {
		return ""
	}
	names := []string{}
	scoped := cfg.OpenWrtGroup()
	for i, g := range cfg.Groups {
		if g.Disabled || &cfg.Groups[i] == scoped || g.Target == model.TargetBlock {
			continue
		}
		if !strings.Contains(raw, compile.DomainTag(g)) {
			continue
		}
		names = dnsRouteGroupNames(names, g, records, ip)
	}
	sort.Strings(names)
	if len(names) > 4 {
		names = append(names[:4], "…")
	}
	note := " · DNS: " + strings.Join(names, ", ")
	if len(domainConflicts(cfg, records)[ip]) > 1 {
		note += " · ambiguous IP, using group order"
	}
	return note
}

// dnsRouteGroupNames adds each name once, even when several answers match the IP.
func dnsRouteGroupNames(names []string, g model.Group, records []domaincache.Record, ip string) []string {
	m := compile.NewDomainMatcher(&model.Config{Groups: []model.Group{g}})
	for _, r := range records {
		if !m.Match(r.Name) {
			continue
		}
		if slices.ContainsFunc(r.Addresses, func(a domaincache.Address) bool { return a.IP == ip }) {
			names = appendUnique(names, r.Name)
		}
	}
	return names
}
