package compile

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

const boundClientClassPrefix = "clients-source-"

// BoundDirectSelector mirrors one failover selector with a different Direct
// leaf. Every other member keeps its original connection tag.
type BoundDirectSelector struct {
	Tag    string
	Direct string
}

// directRouting resolves only the Direct leaf of a policy. It accumulates the
// outbounds actually referenced by route rules, leaving shared DNS and other
// users of the original selectors untouched.
type directRouting struct {
	tags      map[string]string
	chains    map[string]*FailoverChain
	used      map[string]bool
	bindings  map[model.DirectSource]string
	selectors map[[2]string]string
	outbounds []obj
}

func newDirectRouting(c *model.Config, chains []FailoverChain, tags map[string]string) *directRouting {
	d := &directRouting{
		tags: tags, chains: make(map[string]*FailoverChain),
		used:     map[string]bool{tagDirect: true, model.TargetBlock: true},
		bindings: make(map[model.DirectSource]string), selectors: make(map[[2]string]string),
	}
	for _, conn := range c.Connections {
		d.used[conn.ID] = true
	}
	for _, tag := range tags {
		d.used[tag] = true
	}
	for i := range chains {
		fc := &chains[i]
		if slices.Contains(fc.Chain, model.TargetDirect) {
			d.chains[fc.ID] = fc
		}
	}
	return d
}

func isDirect(target string) bool { return target == "" || target == model.TargetDirect }

func (d *directRouting) applies(p policy) bool {
	return p.directSource != (model.DirectSource{}) &&
		(p.mode == model.ModeSplit || (p.mode == model.ModeFull && (isDirect(p.target) || d.chains[p.target] != nil)))
}

func (d *directRouting) outbound(target string, source model.DirectSource) string {
	fc := d.chains[target]
	if source == (model.DirectSource{}) || (!isDirect(target) && fc == nil) {
		return outboundTag(target, d.tags)
	}
	direct := d.bindings[source]
	if direct == "" {
		// Include the addresses so a core bind error identifies the source.
		direct = d.allocateTag("direct-source-" + source.IPv4 + "_" + source.IPv6)
		out := obj{"type": "direct", "tag": direct}
		if source.IPv4 != "" {
			out["inet4_bind_address"] = source.IPv4
		}
		if source.IPv6 != "" {
			out["inet6_bind_address"] = source.IPv6
		}
		d.bindings[source] = direct
		d.outbounds = append(d.outbounds, out)
	}
	if fc == nil {
		return direct
	}
	key := [2]string{fc.ID, direct}
	if tag := d.selectors[key]; tag != "" {
		return tag
	}
	tag := d.allocateTag(fc.Tag + "/" + direct)
	members := slices.Clone(fc.Chain)
	members[slices.Index(members, model.TargetDirect)] = direct
	d.selectors[key] = tag
	fc.BoundDirect = append(fc.BoundDirect, BoundDirectSelector{Tag: tag, Direct: direct})
	d.outbounds = append(d.outbounds, selectorOutbound(tag, members))
	return tag
}

func (d *directRouting) allocateTag(base string) string {
	tag := base
	for i := 1; d.used[tag]; i++ {
		tag = base + "-" + strconv.Itoa(i)
	}
	d.used[tag] = true
	return tag
}

// inlineClientRules keeps every class of a potentially bound client policy in
// one core generation. Reloading separate files can temporarily match neither
// class during address or NDMS membership changes.
func inlineClientRules(c *model.Config) bool {
	return slices.ContainsFunc(c.Networks, func(n model.Network) bool { return n.DirectSource() != (model.DirectSource{}) }) ||
		slices.ContainsFunc(c.Clients, func(cl model.Client) bool { return cl.DirectSource(model.Network{}) != (model.DirectSource{}) })
}

// conflictingClientSources compares resolved settings even if a routing mode
// does not currently use Direct. The core cannot choose between the MACs.
func conflictingClientSources(clients []policy) []string {
	first := make(map[netip.Prefix]model.DirectSource, len(clients))
	var conflicts []string
	for _, p := range clients {
		if p.mode != model.ModeSplit && p.mode != model.ModeFull {
			continue
		}
		if previous, ok := first[p.source]; !ok {
			first[p.source] = p.directSource
		} else if previous != p.directSource {
			conflicts = append(conflicts, p.source.String())
		}
	}
	slices.Sort(conflicts)
	return slices.Compact(conflicts)
}

// populateClientClasses materializes only the bound variants occupied by the
// resolved snapshot. Ordinary classes can still use the watched file layout.
func (d *directRouting) populateClientClasses(base []clientSourceClass, clients []policy, inline bool) ([]clientSourceClass, map[string]string, error) {
	byClass := make(map[string][]string)
	var variants map[string][]clientSourceClass
	var classBases map[string]string
	for _, p := range clients {
		baseTag := clientClass(p)
		tag := baseTag
		if d.applies(p) {
			sum := sha256.Sum256([]byte(baseTag + "\x00" + p.directSource.IPv4 + "\x00" + p.directSource.IPv6))
			tag = boundClientClassPrefix + hex.EncodeToString(sum[:])
			if len(byClass[tag]) == 0 {
				if variants == nil {
					variants = make(map[string][]clientSourceClass)
					classBases = make(map[string]string)
				}
				variants[baseTag] = append(variants[baseTag], clientSourceClass{tag: tag, base: baseTag, directSource: p.directSource})
				classBases[tag] = baseTag
			}
		}
		byClass[tag] = append(byClass[tag], p.source.String())
	}
	classes := orderedClientClasses(base, byClass, variants, inline)
	if len(byClass) != 0 {
		return nil, nil, errors.New("missing compiled client routing class")
	}
	return classes, classBases, nil
}

// orderedClientClasses emits each base followed by its variants and removes
// their membership entries, leaving any unmatched tags for the caller.
func orderedClientClasses(base []clientSourceClass, byClass map[string][]string, variants map[string][]clientSourceClass, inline bool) []clientSourceClass {
	// Inline routing emits only occupied classes, including bound variants.
	capacity := len(base)
	if inline {
		capacity = len(byClass)
	}
	classes := make([]clientSourceClass, 0, capacity)
	add := func(spec clientSourceClass) {
		spec.sources = byClass[spec.tag]
		delete(byClass, spec.tag)
		if len(spec.sources) != 0 || !inline {
			sort.Strings(spec.sources)
			classes = append(classes, spec)
		}
	}
	for _, b := range base {
		add(b)
		vs := variants[b.tag]
		slices.SortFunc(vs, func(a, b clientSourceClass) int { return strings.Compare(a.tag, b.tag) })
		for _, variant := range vs {
			variant.profile = b.profile
			add(variant)
		}
	}
	return classes
}

func (d *directRouting) metadata() (map[string]model.DirectSource, map[string]string) {
	var sources map[string]model.DirectSource
	if len(d.bindings) != 0 {
		sources = make(map[string]model.DirectSource, len(d.bindings))
		for binding, tag := range d.bindings {
			sources[tag] = binding
		}
	}
	var heads map[string]string
	if len(d.selectors) != 0 {
		heads = make(map[string]string, len(d.selectors))
		for key, tag := range d.selectors {
			heads[tag] = key[0]
		}
	}
	return sources, heads
}
