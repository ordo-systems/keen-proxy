package compile

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"iter"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"github.com/miekg/dns"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

const (
	dnsTagPrefix  = "dns-"
	dnsDigestSize = 8
)

// DomainTag changes with group content relevant to the legacy fallback, not
// with binary route attachments or the group's position.
func DomainTag(g model.Group) string {
	g.NativeRuleSets = nil
	raw, _ := json.Marshal(g)
	sum := sha256.Sum256(raw)
	return dnsTagPrefix + hex.EncodeToString(sum[:dnsDigestSize])
}

// IsDNSRuleSetFilename identifies the namespace owned by DNS fallback sets.
func IsDNSRuleSetFilename(name string) bool {
	return isDigestRuleSetFilename(name, dnsTagPrefix, dnsDigestSize)
}

// DomainNames returns sorted, unique domain roots from ordinary enabled routing groups.
func DomainNames(c *model.Config) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, g := range ordinaryGroups(c) {
		if !hasDNSFallback(g) {
			continue
		}
		for raw := range g.ActiveEntries() {
			e, err := model.ParseEntry(raw)
			if err == nil && e.Kind == model.EntryDomain && !seen[e.Domain] {
				seen[e.Domain] = true
				out = append(out, e.Domain)
			}
		}
	}
	sort.Strings(out)
	return out
}

// DomainMatcher normalizes a configuration once, then matches by label suffix.
type DomainMatcher struct{ names map[string]bool }

// NewDomainMatcher indexes normalized group domains for repeated suffix checks.
func NewDomainMatcher(c *model.Config) *DomainMatcher {
	m := &DomainMatcher{names: map[string]bool{}}
	for _, n := range DomainNames(c) {
		m.names[n] = true
	}
	return m
}

// Match accepts an exact domain or any label-delimited subdomain.
func (m *DomainMatcher) Match(name string) bool {
	for suffix := range domainSuffixes(name) {
		if m.names[suffix] {
			return true
		}
	}
	return false
}

// MatchesDomain checks whether a name belongs to an enabled routing group.
func MatchesDomain(c *model.Config, name string) bool { return NewDomainMatcher(c).Match(name) }

// DNSFallbackMatcher indexes only names with an ordinary DNS-derived IP rule.
// Roots covered by a single group share the same tag slice.
type DNSFallbackMatcher struct{ roots map[string][]string }

// NewDNSFallbackMatcher publishes an immutable per-policy suffix index.
func NewDNSFallbackMatcher(c *model.Config) *DNSFallbackMatcher {
	m := &DNSFallbackMatcher{roots: make(map[string][]string)}
	for _, g := range ordinaryGroups(c) {
		if !hasDNSFallback(g) {
			continue
		}
		var group []string
		for raw := range g.ActiveEntries() {
			e, err := model.ParseEntry(raw)
			if err != nil || e.Kind != model.EntryDomain {
				continue
			}
			if group == nil {
				group = []string{DomainTag(*g)}
			}
			if tags := m.roots[e.Domain]; len(tags) == 0 {
				m.roots[e.Domain] = group
			} else if !slices.Contains(tags, group[0]) {
				m.roots[e.Domain] = append(tags, group[0])
			}
		}
	}
	return m
}

// Tags yields the fallback sets for the matching DNS suffixes, not every
// configured group or every cache record. A group can match multiple suffixes.
func (m *DNSFallbackMatcher) Tags(name string) iter.Seq[string] {
	return func(yield func(string) bool) {
		for suffix := range domainSuffixes(name) {
			for _, tag := range m.roots[suffix] {
				if !yield(tag) {
					return
				}
			}
		}
	}
}

func domainSuffixes(name string) iter.Seq[string] {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	return func(yield func(string) bool) {
		for suffix := name; yield(suffix); {
			next, end := dns.NextLabel(suffix, 0)
			if end {
				return
			}
			suffix = suffix[next:]
		}
	}
}

func hasDNSFallback(g *model.Group) bool {
	return !g.IsGeo() && len(g.UDPPorts) == 0 && g.Target != model.TargetBlock
}

// DNSRuleSets builds deterministic IPv4 fallback sets for ordinary enabled routing groups.
// Records must contain fresh cache addresses indexed by normalized DNS names.
// Empty sets match nothing.
func DNSRuleSets(c *model.Config, records map[string][]string) map[string][]byte {
	groupIndex := make([]int, 0, len(c.Groups))
	for gi, g := range ordinaryGroups(c) {
		if hasDNSFallback(g) {
			groupIndex = append(groupIndex, gi)
		}
	}
	cidrs := make([][]string, len(groupIndex))
	if len(records) > 0 {
		roots := map[string][]int{}
		for i, gi := range groupIndex {
			for raw := range c.Groups[gi].ActiveEntries() {
				e, err := model.ParseEntry(raw)
				if err == nil && e.Kind == model.EntryDomain {
					roots[e.Domain] = append(roots[e.Domain], i)
				}
			}
		}
		if len(roots) > 0 {
			seen := make([]map[[4]byte]bool, len(groupIndex))
			matched := make([]bool, len(groupIndex))
			hits := make([]int, 0, len(groupIndex))
			for name, ips := range records {
				for suffix := name; ; {
					for _, i := range roots[suffix] {
						if !matched[i] {
							matched[i] = true
							hits = append(hits, i)
						}
					}
					_, rest, ok := strings.Cut(suffix, ".")
					if !ok {
						break
					}
					suffix = rest
				}
				if len(hits) == 0 {
					continue
				}
				for _, ip := range ips {
					a, err := netip.ParseAddr(ip)
					if err != nil || !a.Is4() {
						continue
					}
					key := a.As4()
					var prefix string
					for _, i := range hits {
						m := seen[i]
						if m == nil {
							m = map[[4]byte]bool{}
							seen[i] = m
						}
						if m[key] {
							continue
						}
						m[key] = true
						if prefix == "" {
							prefix = netip.PrefixFrom(a, 32).String()
						}
						cidrs[i] = append(cidrs[i], prefix)
					}
				}
				for _, i := range hits {
					matched[i] = false
				}
				hits = hits[:0]
			}
		}
	}
	out := make(map[string][]byte, len(groupIndex))
	for i, gi := range groupIndex {
		p := cidrs[i]
		sort.Strings(p)
		if len(p) == 0 {
			p = []string{noSource}
		}
		out[DomainTag(c.Groups[gi])+".json"], _ = json.Marshal(obj{"version": 3, "rules": []obj{{"ip_cidr": p}}})
	}
	return out
}
