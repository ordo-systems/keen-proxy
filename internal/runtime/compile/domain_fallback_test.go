package compile

import (
	"encoding/json"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route/rule"
	sjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
)

func TestDNSRuleSetFilenamesMatchesDNSRuleSets(t *testing.T) {
	cfg, err := model.Parse([]byte(`
intercept: {mode: tproxy}
groups:
  - {name: Routed, target: direct, entries: [example.com]}
  - {name: Blocked, target: block, entries: [blocked.example]}
  - {name: UDP, target: direct, udp_ports: [3478]}
  - {name: Geo, target: direct, countries: [us]}
networks:
  - {name: Home, cidr: 192.0.2.0/24, mode: split}
`))
	require.NoError(t, err)
	got := DNSRuleSetFilenames(cfg)
	sets := DNSRuleSets(cfg, nil)
	want := make(map[string]bool, len(sets))
	for name := range sets {
		want[name] = true
	}
	require.Equal(t, want, got)
	require.Len(t, got, 1)
}

func TestDNSFallbackOnlyWithoutDomain(t *testing.T) {
	item, err := rule.NewDomainRegexItem([]string{".+"})
	require.NoError(t, err)
	assert.False(t, item.Match(&adapter.InboundContext{}), "empty metadata has domain")
	assert.True(t, item.Match(&adapter.InboundContext{Domain: "other.test"}), "guard must see unrelated domain")
	cfg, err := model.Parse([]byte(testYAML))
	require.NoError(t, err)
	out, err := Compile(Input{Config: cfg, RuleSetDir: t.TempDir()})
	require.NoError(t, err)
	assert.Contains(t, string(out.SingBox), `"domain_regex"`, "DNS fallback absent")
	assert.Contains(t, string(out.SingBox), "dns-", "DNS fallback absent")
}

func TestDuplicateGroupsDoNotDuplicateDNSDeclarations(t *testing.T) {
	cfg, err := model.Parse([]byte(`
groups:
  - {name: Same, target: direct, entries: [example.com]}
  - {name: Same, target: direct, entries: [example.com]}
networks:
  - {name: Home, cidr: 192.0.2.0/24, mode: split}
`))
	require.NoError(t, err)
	out, err := Compile(Input{Config: cfg, RuleSetDir: t.TempDir()})
	require.NoError(t, err)
	type routeRule struct {
		RuleSet []string    `json:"rule_set"`
		Rules   []routeRule `json:"rules"`
	}
	var compiled struct {
		Route struct {
			RuleSet []struct{ Tag string } `json:"rule_set"`
			Rules   []routeRule            `json:"rules"`
		} `json:"route"`
	}
	require.NoError(t, json.Unmarshal(out.SingBox, &compiled))
	seen := map[string]bool{}
	dnsDeclarations := 0
	for _, set := range compiled.Route.RuleSet {
		assert.False(t, seen[set.Tag], "duplicate rule-set declaration %q", set.Tag)
		seen[set.Tag] = true
		if strings.HasPrefix(set.Tag, dnsTagPrefix) {
			dnsDeclarations++
		}
	}
	assert.Equal(t, 1, dnsDeclarations, "DNS rule-set declarations")
	dnsReferenced := false
	var checkReferences func([]routeRule)
	checkReferences = func(rules []routeRule) {
		for _, r := range rules {
			for _, tag := range r.RuleSet {
				assert.True(t, seen[tag], "unresolved route rule-set reference %q", tag)
				dnsReferenced = dnsReferenced || strings.HasPrefix(tag, dnsTagPrefix)
			}
			checkReferences(r.Rules)
		}
	}
	checkReferences(compiled.Route.Rules)
	assert.True(t, dnsReferenced, "routes do not reference the DNS rule set")
}

func TestFallbackGroupsReordered(t *testing.T) {
	g := model.Group{Name: "one", Target: "direct", Entries: []string{"example.com"}}
	cfg := &model.Config{Groups: []model.Group{g}}
	sets := DNSRuleSets(cfg, map[string][]string{"www.example.com": {"203.0.113.1"}, "notexample.com": {"203.0.113.2"}})
	raw := sets[DomainTag(g)+".json"]
	assert.Contains(t, string(raw), "203.0.113.1/32")
	assert.NotContains(t, string(raw), "203.0.113.2")
	tag := DomainTag(g)
	cfg.Groups = append([]model.Group{{Name: "new"}}, g)
	assert.Equal(t, raw, DNSRuleSets(cfg, map[string][]string{"www.example.com": {"203.0.113.1"}})[tag+".json"], "identity depends on index")
	g.Target = "block"
	assert.NotEqual(t, tag, DomainTag(g), "changed group reused identity")
}

func TestDNSFallbackMatchesTopLevelSuffixAtLabelBoundary(t *testing.T) {
	group := model.Group{Name: "tld", Target: "direct", Entries: []string{"*.ru"}}
	cfg := &model.Config{Groups: []model.Group{group}}
	matcher := NewDomainMatcher(cfg)
	assert.False(t, matcher.Match(`example\.ru.`), "escaped dot inside a DNS label matched the ru suffix")
	records := map[string][]string{
		"ru":             {"203.0.113.1"},
		"www.example.ru": {"203.0.113.2"},
		"guru":           {"203.0.113.3"},
		"example.ru.com": {"203.0.113.4"},
	}
	for name := range records {
		want := name == "ru" || name == "www.example.ru"
		assert.Equal(t, want, matcher.Match(name), "Match(%q)", name)
	}
	got := DNSRuleSets(cfg, records)[DomainTag(group)+".json"]
	want := `{"rules":[{"ip_cidr":["203.0.113.1/32","203.0.113.2/32"]}],"version":3}`
	assert.Equal(t, want, string(got))
}

// referenceDNSRuleSets keeps the original entry-major traversal as an oracle.
// It matches raw names by byte suffix, exactly as the optimized scan must.
func referenceDNSRuleSets(c *model.Config, records map[string][]string) map[string][]byte {
	out := map[string][]byte{}
	for _, g := range c.Groups {
		if g.Disabled || g.IsGeo() || g.Target == model.TargetBlock {
			continue
		}
		seen := map[string]bool{}
		cidrs := []string{}
		for raw := range g.ActiveEntries() {
			e, err := model.ParseEntry(raw)
			if err != nil || e.Kind != model.EntryDomain {
				continue
			}
			for name, ips := range records {
				if name != e.Domain && !strings.HasSuffix(name, "."+e.Domain) {
					continue
				}
				for _, ip := range ips {
					a, err := netip.ParseAddr(ip)
					if err != nil || !a.Is4() {
						continue
					}
					p := netip.PrefixFrom(a, 32).String()
					if !seen[p] {
						seen[p] = true
						cidrs = append(cidrs, p)
					}
				}
			}
		}
		sort.Strings(cidrs)
		if len(cidrs) == 0 {
			cidrs = []string{noSource}
		}
		out[DomainTag(g)+".json"], _ = json.Marshal(obj{"version": 3, "rules": []obj{{"ip_cidr": cidrs}}})
	}
	return out
}

func TestDNSRuleSetsMatchesReference(t *testing.T) {
	cfg := &model.Config{Groups: []model.Group{
		{Name: "overlap", Target: "direct", Entries: []string{"example.com", "*.example.com", "deep.example.com", "*.ru", "10.0.0.0/8"}},
		{Name: "also", Target: "vpn", Entries: []string{"example.com", "other.test"}},
		{Name: "prefix", Target: "direct", Entries: []string{"192.0.2.0/24"}},
		{Name: "off", Target: "direct", Disabled: true, Entries: []string{"example.com", "off.test"}},
		{Name: "geo", Target: "direct", Countries: []string{"RU"}, Entries: []string{"example.com", "geo.test"}},
	}}
	records := map[string][]string{
		"example.com":           {"203.0.113.10", "2001:db8::10", "nope", "203.0.113.10"},
		"www.example.com":       {"203.0.113.11", "203.0.113.10"},
		"deep.example.com":      {"203.0.113.12"},
		"www.deep.example.com":  {"203.0.113.13"},
		"host.other.test":       {"203.0.113.20"},
		"www.example.ru":        {"203.0.113.14"},
		"guru":                  {"203.0.113.15"},
		"example.ru.com":        {"203.0.113.16"},
		"notexample.com":        {"203.0.113.17"},
		"WWW.Example.com":       {"203.0.113.18"},
		"trailing.example.com.": {"203.0.113.19"},
		"www.off.test":          {"203.0.113.30"},
		"www.geo.test":          {"203.0.113.31"},
	}
	got := DNSRuleSets(cfg, records)
	want := referenceDNSRuleSets(cfg, records)
	require.Len(t, got, len(want))
	for name, raw := range want {
		assert.Equal(t, raw, got[name], "%s", name)
	}
	overlap := got[DomainTag(cfg.Groups[0])+".json"]
	wantOverlap := `{"rules":[{"ip_cidr":["203.0.113.10/32","203.0.113.11/32","203.0.113.12/32","203.0.113.13/32","203.0.113.14/32"]}],"version":3}`
	assert.Equal(t, wantOverlap, string(overlap))
	also := got[DomainTag(cfg.Groups[1])+".json"]
	wantAlso := `{"rules":[{"ip_cidr":["203.0.113.10/32","203.0.113.11/32","203.0.113.12/32","203.0.113.13/32","203.0.113.20/32"]}],"version":3}`
	assert.Equal(t, wantAlso, string(also))
}

func TestDNSRuleSetsDedupesSharedAddresses(t *testing.T) {
	group := model.Group{Name: "cdn", Target: "direct", Entries: []string{"cdn.test"}}
	cfg := &model.Config{Groups: []model.Group{group}}
	records := map[string][]string{}
	for _, name := range []string{"a.cdn.test", "b.cdn.test", "cdn.test", "c.cdn.test"} {
		records[name] = []string{"203.0.113.7", "203.0.113.7"}
	}
	records["d.cdn.test"] = []string{"203.0.113.6", "2001:db8::6", "::ffff:203.0.113.8"}
	got := DNSRuleSets(cfg, records)[DomainTag(group)+".json"]
	want := `{"rules":[{"ip_cidr":["203.0.113.6/32","203.0.113.7/32"]}],"version":3}`
	assert.Equal(t, want, string(got))
}

func TestDNSRuleSetsEmptyCacheKeepsSentinelAndSkipsDisabledGeo(t *testing.T) {
	cfg := &model.Config{Groups: []model.Group{
		{Name: "on", Target: "direct", Entries: []string{"example.com"}},
		{Name: "off", Target: "direct", Disabled: true, Entries: []string{"example.com"}},
		{Name: "geo", Target: "direct", Countries: []string{"RU"}, Entries: []string{"example.com"}},
	}}
	want := `{"rules":[{"ip_cidr":["255.255.255.255/32"]}],"version":3}`
	for _, records := range []map[string][]string{nil, {}, {"example.com": {"2001:db8::1", "bad"}}} {
		got := DNSRuleSets(cfg, records)
		require.Len(t, got, 1)
		raw := got[DomainTag(cfg.Groups[0])+".json"]
		assert.Equal(t, want, string(raw))
		for _, g := range cfg.Groups[1:] {
			assert.NotContains(t, got, DomainTag(g)+".json", "disabled/geo group %q produced a set", g.Name)
		}
	}
	assert.Equal(t, referenceDNSRuleSets(cfg, nil)[DomainTag(cfg.Groups[0])+".json"], DNSRuleSets(cfg, nil)[DomainTag(cfg.Groups[0])+".json"], "nil cache diverges from reference")
}

func TestBlockGroupExcludesDNSDerivedIPRules(t *testing.T) {
	cfg, err := model.Parse([]byte(`
lan: {interface: br0, wan: eth0}
dns: {upstreams: ["https://1.1.1.1/dns-query"]}
intercept: {mode: tproxy}
connections:
  - id: vpn
    type: singbox
    outbound: {type: direct}
groups:
  - {name: Blocked, target: block, entries: [evil.example, shared.example, "203.0.113.50/32"]}
  - {name: Routed, target: vpn, entries: [routed.example, shared.example]}
networks:
  - {name: Home, cidr: 192.0.2.0/24, mode: split}
`))
	require.NoError(t, err)
	dir := t.TempDir()
	out, err := Compile(Input{Config: cfg, RuleSetDir: dir})
	require.NoError(t, err)

	blockTag := DomainTag(cfg.Groups[0])
	routedTag := DomainTag(cfg.Groups[1])

	assert.NotContains(t, out.RuleSets, blockTag+".json", "Block group emitted DNS fallback rule set %s.json", blockTag)
	assert.NotContains(t, string(out.SingBox), `"`+blockTag+`"`, "compiled sing-box references Block group DNS fallback tag %s", blockTag)
	assert.Equal(t, []string{"routed.example", "shared.example"}, DomainNames(cfg))
	assert.False(t, MatchesDomain(cfg, "sub.evil.example"), "Block-only domain matched DomainMatcher")
	fallback := NewDNSFallbackMatcher(cfg)
	assert.Empty(t, slices.Collect(fallback.Tags("evil.example")), "Block-only domain matched DNSFallbackMatcher")
	assert.Equal(t, []string{routedTag}, slices.Collect(fallback.Tags("shared.example")))

	records := map[string][]string{
		"evil.example":   {"198.51.100.1"},
		"shared.example": {"198.51.100.2"},
		"routed.example": {"198.51.100.3"},
	}
	dnsSets := DNSRuleSets(cfg, records)
	assert.NotContains(t, dnsSets, blockTag+".json", "DNSRuleSets emitted set for Block group %s.json", blockTag)
	raw := string(dnsSets[routedTag+".json"])
	assert.Contains(t, raw, "198.51.100.2/32", "unexpected routed DNS rule set")
	assert.Contains(t, raw, "198.51.100.3/32", "unexpected routed DNS rule set")
	assert.NotContains(t, raw, "198.51.100.1/32", "unexpected routed DNS rule set")

	sets := maps.Clone(out.RuleSets)
	maps.Copy(sets, dnsSets)
	for name, raw := range sets {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), raw, 0o600))
	}
	ctx := engine.Context(t.Context())
	opts, err := sjson.UnmarshalExtendedContext[option.Options](ctx, out.SingBox)
	require.NoError(t, err)
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	require.NoError(t, err)
	t.Cleanup(func() { _ = instance.Close() })
	rules := instance.Router().Rules()
	for _, r := range rules {
		require.NoError(t, r.Start())
	}

	const splitClient, otherClient = "192.0.2.10", "198.51.100.10"
	for _, tc := range []struct{ name, source, dest, host, want string }{
		{"block DNS answer does not reject another client IP-only", otherClient, "198.51.100.1", "", "direct"},
		{"block DNS answer does not reject split client IP-only", splitClient, "198.51.100.1", "", "direct"},
		{"blocked sniffed domain still rejects", splitClient, "198.51.100.1", "sub.evil.example", "reject"},
		{"shared sniffed domain still rejects globally", splitClient, "198.51.100.2", "shared.example", "reject"},
		{"explicit blocked IP still rejects", otherClient, "203.0.113.50", "", "reject"},
		{"routed DNS fallback still routes IP-only", splitClient, "198.51.100.3", "", "vpn"},
		{"shared DNS fallback still routes IP-only", splitClient, "198.51.100.2", "", "vpn"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			meta := adapter.InboundContext{
				Source:      M.Socksaddr{Addr: netip.MustParseAddr(tc.source)},
				Destination: M.Socksaddr{Addr: netip.MustParseAddr(tc.dest)},
				Domain:      tc.host,
			}
			got := opts.Route.Final
			for _, r := range rules {
				meta.ResetRuleCache()
				if !adapter.IsFinalAction(r.Action()) || !r.Match(&meta) {
					continue
				}
				got = r.Action().Type()
				if action, ok := r.Action().(*rule.RuleActionRoute); ok {
					got = action.Outbound
				}
				break
			}
			assert.Equal(t, tc.want, got)
		})
	}
}
