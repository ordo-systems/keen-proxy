package compile

import (
	"encoding/json"
	"iter"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"github.com/miekg/dns"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/domain/ruletags"
)

const (
	dnsTagPrefix  = ruletags.DNSTagPrefix
	dnsDigestSize = ruletags.DNSDigestSize
)

// DomainTag changes with group content relevant to the legacy fallback, not
// with binary route attachments or the group's position.
func DomainTag(g model.Group) string {
	return ruletags.DomainTag(g)
}

// IsDNSRuleSetFilename identifies the namespace owned by DNS fallback sets.
func IsDNSRuleSetFilename(name string) bool {
	return isDigestRuleSetFilename(name, dnsTagPrefix, dnsDigestSize)
}

// activeDomainRoots yields normalized active domain roots in entry order,
// including duplicates, and skips invalid or non-domain entries.
func activeDomainRoots(g *model.Group) iter.Seq[string] {
	return func(yield func(string) bool) {
		for raw := range g.ActiveEntries() {
			e, err := model.ParseEntry(raw)
			if err != nil || e.Kind != model.EntryDomain {
				continue
			}
			if !yield(e.Domain) {
				return
			}
		}
	}
}

// groupDomainRoots returns unique domain roots from ordinary enabled routing groups.
func groupDomainRoots(c *model.Config) map[string]bool {
	roots := map[string]bool{}
	for _, g := range ordinaryGroups(c) {
		if !hasDNSFallback(g) {
			continue
		}
		for root := range activeDomainRoots(g) {
			roots[root] = true
		}
	}
	return roots
}

// DomainNames returns the sorted group domain roots that need upstream DNS.
// Names with a local record are omitted: clients never see an upstream address.
func DomainNames(c *model.Config) []string {
	local := c.DNS.LocalDNS()
	out := []string{}
	for root := range groupDomainRoots(c) {
		if _, ok := local.Lookup(root); !ok {
			out = append(out, root)
		}
	}
	sort.Strings(out)
	return out
}

// DomainMatcher normalizes a configuration once, then matches by label suffix.
// Names with a local record do not match, though their subdomains still can.
type DomainMatcher struct {
	names map[string]bool
	local model.LocalDNS
}

// NewDomainMatcher indexes normalized group domains for repeated suffix checks.
func NewDomainMatcher(c *model.Config) *DomainMatcher {
	return &DomainMatcher{names: groupDomainRoots(c), local: c.DNS.LocalDNS()}
}

// Match accepts an exact domain or any label-delimited subdomain.
func (m *DomainMatcher) Match(name string) bool {
	if _, ok := m.local.Lookup(name); ok {
		return false
	}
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
		for root := range activeDomainRoots(g) {
			if group == nil {
				group = []string{DomainTag(*g)}
			}
			if tags := m.roots[root]; len(tags) == 0 {
				m.roots[root] = group
			} else if !slices.Contains(tags, group[0]) {
				m.roots[root] = append(tags, group[0])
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

// DNSRuleSetFilenames returns the active DNS fallback rule-set filenames for c
// without compiling or marshaling rule-set payloads.
func DNSRuleSetFilenames(c *model.Config) map[string]bool {
	out := make(map[string]bool)
	for _, g := range ordinaryGroups(c) {
		if hasDNSFallback(g) {
			out[DomainTag(*g)+".json"] = true
		}
	}
	return out
}

// DNSRuleSets builds deterministic IPv4 fallback sets for ordinary enabled routing groups.
// Records must contain fresh cache addresses indexed by normalized DNS names.
// Empty sets match nothing.
func DNSRuleSets(c *model.Config, records map[string][]string) map[string][]byte {
	groups := make([]*model.Group, 0, len(c.Groups))
	for _, g := range ordinaryGroups(c) {
		if hasDNSFallback(g) {
			groups = append(groups, g)
		}
	}
	cidrs := make([][]string, len(groups))
	populateDNSRuleSetCIDRs(groups, records, cidrs)

	out := make(map[string][]byte, len(groups))
	for i, g := range groups {
		p := cidrs[i]
		sort.Strings(p)
		if len(p) == 0 {
			p = []string{noSource}
		}
		out[DomainTag(*g)+".json"], _ = json.Marshal(obj{"version": 3, "rules": []obj{{"ip_cidr": p}}})
	}
	return out
}

// populateDNSRuleSetCIDRs indexes the active roots before scanning the cache once.
func populateDNSRuleSetCIDRs(groups []*model.Group, records map[string][]string, cidrs [][]string) {
	if len(records) == 0 {
		return
	}
	roots := map[string][]int{}
	for i, g := range groups {
		for root := range activeDomainRoots(g) {
			roots[root] = append(roots[root], i)
		}
	}
	if len(roots) == 0 {
		return
	}
	seen := make([]map[[4]byte]bool, len(groups))
	matched := make([]bool, len(groups))
	hits := make([]int, 0, len(groups))
	for name, ips := range records {
		hits = dnsRuleSetRecordGroups(name, roots, matched, hits[:0])
		if len(hits) > 0 {
			appendDNSRuleSetAddresses(ips, hits, seen, cidrs)
		}
	}
}

// dnsRuleSetRecordGroups deduplicates overlapping roots for one raw cache name.
// The marks and hit buffer are reused across records.
func dnsRuleSetRecordGroups(name string, roots map[string][]int, matched []bool, hits []int) []int {
	for suffix, more := name, true; more; {
		for _, i := range roots[suffix] {
			if !matched[i] {
				matched[i] = true
				hits = append(hits, i)
			}
		}
		_, suffix, more = strings.Cut(suffix, ".")
	}
	for _, i := range hits {
		matched[i] = false
	}
	return hits
}

// appendDNSRuleSetAddresses deduplicates IPv4 addresses per group across records.
// The formatted prefix is shared between groups accepting the same answer.
func appendDNSRuleSetAddresses(ips []string, hits []int, seen []map[[4]byte]bool, cidrs [][]string) {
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
}
