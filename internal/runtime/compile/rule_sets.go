package compile

import (
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/domain/ruletags"
)

// groupSet associates shared match sets with a target and optional country exclusion.
type groupSet struct {
	tags   []string
	target string
	group  int // index of the originating configured group
	// invert matches addresses outside the union of country sets.
	invert bool
	dns    bool
	native bool
}

// match combines group sets with OR and optionally inverts their entire union.
func (g groupSet) match() obj {
	m := obj{"rule_set": g.tags}
	if g.invert {
		m["invert"] = true
	}
	if g.dns {
		return obj{"type": "logical", "mode": "and", "rules": []obj{m, {"domain_regex": []string{".+"}, "invert": true}}}
	}
	return m
}

// Rule-set tag prefixes of the local sets the daemon fills from IP databases.
const (
	CountryTagPrefix  = ruletags.CountryTagPrefix
	CategoryTagPrefix = ruletags.CategoryTagPrefix
)

// NativeRuleSetTagPrefix identifies binary rule sets by content digest.
const NativeRuleSetTagPrefix = ruletags.NativeRuleSetTagPrefix

// geoCodes lists the country codes and category labels whose local rule-set
// files the daemon must populate.
type geoCodes struct{ countries, categories []string }

// groupRuleSets shares match sets across sources. Routed tiers are explicit
// entries and UDP ports, DNS-to-IP fallback, native binaries, then IP-database groups.
func groupRuleSets(c *model.Config, dir, nativeDir string) (sets []obj, block, routed []groupSet, geo geoCodes) {
	decl := groupRuleSetDeclarations{localTags: make(map[string]bool)}
	var explicit, database groupSetTier
	for i, g := range ordinaryGroups(c) {
		gs := groupSet{target: g.Target, group: i}
		if g.IsGeo() {
			gs.tags = decl.geoTags(g, dir, &geo)
			if len(gs.tags) != 0 {
				gs.invert = g.Except
				database.add(gs)
			}
			continue
		}
		if rule := groupInlineRule(g, c.Intercept.Mode); rule != nil {
			tag := ruletags.GroupTagPrefix + strconv.Itoa(i)
			decl.sets = append(decl.sets, obj{"type": "inline", "tag": tag, "rules": []obj{rule}})
			gs.tags = []string{tag}
			explicit.add(gs)
		}
	}

	dns, native := decl.fallbackGroups(c, dir, nativeDir)
	sort.Strings(geo.countries)
	sort.Strings(geo.categories)
	routed = append(explicit.routed, dns...)
	routed = append(routed, native...)
	routed = append(routed, database.routed...)
	// Resolve pins after classification: a missing member blocks only this
	// route's sources, never the global blocking tier.
	for i := range routed {
		routed[i].target = c.GroupTarget(&c.Groups[routed[i].group])
	}
	return decl.sets, append(explicit.block, database.block...), routed, geo
}

// groupSetTier classifies global blocks by their configured target, not a resolved pin.
type groupSetTier struct{ block, routed []groupSet }

func (t *groupSetTier) add(gs groupSet) {
	if gs.target == model.TargetBlock {
		t.block = append(t.block, gs)
	} else {
		t.routed = append(t.routed, gs)
	}
}

// groupRuleSetDeclarations emits each file-backed tag once in first-use order.
type groupRuleSetDeclarations struct {
	sets      []obj
	localTags map[string]bool
}

func (d *groupRuleSetDeclarations) local(tag, format string, path func() string) bool {
	if d.localTags[tag] {
		return false
	}
	d.localTags[tag] = true
	d.sets = append(d.sets, obj{"type": "local", "tag": tag, "format": format, "path": path()})
	return true
}

// geoTags keeps configured match order while requesting each database file once.
func (d *groupRuleSetDeclarations) geoTags(g *model.Group, dir string, geo *geoCodes) []string {
	var tags []string
	add := func(prefix, code string, list *[]string) {
		tag := prefix + strings.ToLower(code)
		tags = append(tags, tag)
		if d.local(tag, "source", func() string { return filepath.Join(dir, tag+".json") }) {
			*list = append(*list, code)
		}
	}
	for cc := range g.ActiveCountries() {
		add(CountryTagPrefix, cc, &geo.countries)
	}
	for cat := range g.ActiveCategories() {
		add(CategoryTagPrefix, cat, &geo.categories)
	}
	return tags
}

// groupInlineRule builds the explicit match independently of DNS fallback.
func groupInlineRule(g *model.Group, mode model.InterceptMode) obj {
	if len(g.UDPPorts) != 0 {
		return udpGroupRule(g, mode)
	}
	var domains, cidrs []string
	for raw := range g.ActiveEntries() {
		e, err := model.ParseEntry(raw)
		if err != nil {
			continue
		}
		if e.Kind == model.EntryDomain {
			domains = append(domains, e.Domain)
		} else {
			cidrs = append(cidrs, e.Prefix.String())
		}
	}
	if len(domains) == 0 && len(cidrs) == 0 {
		return nil
	}
	rule := obj{}
	if len(domains) > 0 {
		rule["domain_suffix"] = domains
	}
	if len(cidrs) > 0 {
		rule["ip_cidr"] = cidrs
	}
	return rule
}

// udpGroupRule shares the port match without changing interception policy.
func udpGroupRule(g *model.Group, mode model.InterceptMode) obj {
	if mode != model.InterceptTProxy || g.Target == model.TargetBlock {
		return nil
	}
	ranges := make([]string, 0, len(g.UDPPorts))
	for _, raw := range g.UDPPorts {
		start, end, err := model.ParseUDPPortRange(raw)
		if err != nil {
			return nil
		}
		ranges = append(ranges, strconv.Itoa(int(start))+":"+strconv.Itoa(int(end)))
	}
	return obj{"network": "udp", "port_range": ranges}
}

// fallbackGroups emits DNS and native declarations in per-group order even
// though DNS and native matches run in separate routing tiers.
func (d *groupRuleSetDeclarations) fallbackGroups(c *model.Config, dir, nativeDir string) (dns, native []groupSet) {
	digests := make(map[string]string, len(c.NativeRuleSets))
	for _, s := range c.NativeRuleSets {
		digests[s.ID] = s.Digest
	}
	for i, g := range ordinaryGroups(c) {
		if !hasDNSFallback(g) {
			continue
		}
		tag := DomainTag(*g)
		d.local(tag, "source", func() string { return filepath.Join(dir, tag+".json") })
		dns = append(dns, groupSet{tags: []string{tag}, group: i, dns: true})
		if len(g.NativeRuleSets) != 0 {
			tags := d.nativeTags(g.NativeRuleSets, digests, nativeDir)
			native = append(native, groupSet{tags: tags, group: i, native: true})
		}
	}
	return dns, native
}

// nativeTags retains attachment order while collapsing aliases for one digest.
func (d *groupRuleSetDeclarations) nativeTags(ids []string, digests map[string]string, dir string) []string {
	tags := make([]string, 0, len(ids))
	for _, id := range ids {
		digest := digests[id] // references were validated by model
		tag := NativeRuleSetTagPrefix + digest
		d.local(tag, "binary", func() string { return model.NativeRuleSetPath(dir, digest) })
		if !slices.Contains(tags, tag) {
			tags = append(tags, tag)
		}
	}
	return tags
}
