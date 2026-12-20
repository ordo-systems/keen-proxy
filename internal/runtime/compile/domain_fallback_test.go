package compile

import (
	"bytes"
	"encoding/json"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route/rule"
	sjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
)

func TestDNSFallbackOnlyWithoutDomain(t *testing.T) {
	item, err := rule.NewDomainRegexItem([]string{".+"})
	if err != nil {
		t.Fatal(err)
	}
	if item.Match(&adapter.InboundContext{}) {
		t.Fatal("empty metadata has domain")
	}
	if !item.Match(&adapter.InboundContext{Domain: "other.test"}) {
		t.Fatal("guard must see unrelated domain")
	}
	cfg, err := model.Parse([]byte(testYAML))
	if err != nil {
		t.Fatal(err)
	}
	out, err := Compile(Input{Config: cfg, RuleSetDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(out.SingBox, []byte(`"domain_regex"`)) || !bytes.Contains(out.SingBox, []byte(`dns-`)) {
		t.Fatal("DNS fallback absent")
	}
}

func TestDuplicateGroupsDoNotDuplicateDNSDeclarations(t *testing.T) {
	cfg, err := model.Parse([]byte(`
groups:
  - {name: Same, target: direct, entries: [example.com]}
  - {name: Same, target: direct, entries: [example.com]}
networks:
  - {name: Home, cidr: 192.0.2.0/24, mode: split}
`))
	if err != nil {
		t.Fatal(err)
	}
	out, err := Compile(Input{Config: cfg, RuleSetDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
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
	if err := json.Unmarshal(out.SingBox, &compiled); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	dnsDeclarations := 0
	for _, set := range compiled.Route.RuleSet {
		if seen[set.Tag] {
			t.Errorf("duplicate rule-set declaration %q", set.Tag)
		}
		seen[set.Tag] = true
		if strings.HasPrefix(set.Tag, dnsTagPrefix) {
			dnsDeclarations++
		}
	}
	if dnsDeclarations != 1 {
		t.Errorf("DNS rule-set declarations = %d, want 1", dnsDeclarations)
	}
	dnsReferenced := false
	var checkReferences func([]routeRule)
	checkReferences = func(rules []routeRule) {
		for _, r := range rules {
			for _, tag := range r.RuleSet {
				if !seen[tag] {
					t.Errorf("unresolved route rule-set reference %q", tag)
				}
				dnsReferenced = dnsReferenced || strings.HasPrefix(tag, dnsTagPrefix)
			}
			checkReferences(r.Rules)
		}
	}
	checkReferences(compiled.Route.Rules)
	if !dnsReferenced {
		t.Error("routes do not reference the DNS rule set")
	}
}

func TestFallbackGroupsReordered(t *testing.T) {
	g := model.Group{Name: "one", Target: "direct", Entries: []string{"example.com"}}
	cfg := &model.Config{Groups: []model.Group{g}}
	sets := DNSRuleSets(cfg, map[string][]string{"www.example.com": {"203.0.113.1"}, "notexample.com": {"203.0.113.2"}})
	raw := sets[DomainTag(g)+".json"]
	if !bytes.Contains(raw, []byte("203.0.113.1/32")) || bytes.Contains(raw, []byte("203.0.113.2")) {
		t.Fatal(string(raw))
	}
	tag := DomainTag(g)
	cfg.Groups = append([]model.Group{{Name: "new"}}, g)
	if !bytes.Equal(raw, DNSRuleSets(cfg, map[string][]string{"www.example.com": {"203.0.113.1"}})[tag+".json"]) {
		t.Fatal("identity depends on index")
	}
	g.Target = "block"
	if DomainTag(g) == tag {
		t.Fatal("changed group reused identity")
	}
}

func TestDNSFallbackMatchesTopLevelSuffixAtLabelBoundary(t *testing.T) {
	group := model.Group{Name: "tld", Target: "direct", Entries: []string{"*.ru"}}
	cfg := &model.Config{Groups: []model.Group{group}}
	matcher := NewDomainMatcher(cfg)
	if matcher.Match(`example\.ru.`) {
		t.Fatal("escaped dot inside a DNS label matched the ru suffix")
	}
	records := map[string][]string{
		"ru":             {"203.0.113.1"},
		"www.example.ru": {"203.0.113.2"},
		"guru":           {"203.0.113.3"},
		"example.ru.com": {"203.0.113.4"},
	}
	for name := range records {
		want := name == "ru" || name == "www.example.ru"
		if got := matcher.Match(name); got != want {
			t.Errorf("Match(%q) = %t, want %t", name, got, want)
		}
	}
	got := DNSRuleSets(cfg, records)[DomainTag(group)+".json"]
	want := `{"rules":[{"ip_cidr":["203.0.113.1/32","203.0.113.2/32"]}],"version":3}`
	if string(got) != want {
		t.Fatalf("fallback rule-set = %s, want %s", got, want)
	}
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
	if len(got) != len(want) {
		t.Fatalf("rule-set count = %d, want %d", len(got), len(want))
	}
	for name, raw := range want {
		if !bytes.Equal(got[name], raw) {
			t.Errorf("%s = %s, want %s", name, got[name], raw)
		}
	}
	overlap := got[DomainTag(cfg.Groups[0])+".json"]
	wantOverlap := `{"rules":[{"ip_cidr":["203.0.113.10/32","203.0.113.11/32","203.0.113.12/32","203.0.113.13/32","203.0.113.14/32"]}],"version":3}`
	if string(overlap) != wantOverlap {
		t.Fatalf("overlap set = %s, want %s", overlap, wantOverlap)
	}
	also := got[DomainTag(cfg.Groups[1])+".json"]
	wantAlso := `{"rules":[{"ip_cidr":["203.0.113.10/32","203.0.113.11/32","203.0.113.12/32","203.0.113.13/32","203.0.113.20/32"]}],"version":3}`
	if string(also) != wantAlso {
		t.Fatalf("overlapping group set = %s, want %s", also, wantAlso)
	}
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
	if string(got) != want {
		t.Fatalf("shared-address set = %s, want %s", got, want)
	}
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
		if len(got) != 1 {
			t.Fatalf("rule-set count = %d, want 1", len(got))
		}
		raw := got[DomainTag(cfg.Groups[0])+".json"]
		if string(raw) != want {
			t.Fatalf("fallback rule-set = %s, want %s", raw, want)
		}
		for _, g := range cfg.Groups[1:] {
			if _, ok := got[DomainTag(g)+".json"]; ok {
				t.Fatalf("disabled/geo group %q produced a set", g.Name)
			}
		}
	}
	if !bytes.Equal(DNSRuleSets(cfg, nil)[DomainTag(cfg.Groups[0])+".json"], referenceDNSRuleSets(cfg, nil)[DomainTag(cfg.Groups[0])+".json"]) {
		t.Fatal("nil cache diverges from reference")
	}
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
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	out, err := Compile(Input{Config: cfg, RuleSetDir: dir})
	if err != nil {
		t.Fatal(err)
	}

	blockTag := DomainTag(cfg.Groups[0])
	routedTag := DomainTag(cfg.Groups[1])

	if _, ok := out.RuleSets[blockTag+".json"]; ok {
		t.Fatalf("Block group emitted DNS fallback rule set %s.json", blockTag)
	}
	if bytes.Contains(out.SingBox, []byte(`"`+blockTag+`"`)) {
		t.Fatalf("compiled sing-box references Block group DNS fallback tag %s", blockTag)
	}
	if got := DomainNames(cfg); !slices.Equal(got, []string{"routed.example", "shared.example"}) {
		t.Fatalf("DomainNames = %v, want [routed.example shared.example]", got)
	}
	if MatchesDomain(cfg, "sub.evil.example") {
		t.Fatal("Block-only domain matched DomainMatcher")
	}
	fallback := NewDNSFallbackMatcher(cfg)
	if tags := slices.Collect(fallback.Tags("evil.example")); len(tags) != 0 {
		t.Fatalf("Block-only domain matched DNSFallbackMatcher: %v", tags)
	}
	if tags := slices.Collect(fallback.Tags("shared.example")); !slices.Equal(tags, []string{routedTag}) {
		t.Fatalf("shared domain fallback tags = %v, want [%s]", tags, routedTag)
	}

	records := map[string][]string{
		"evil.example":   {"198.51.100.1"},
		"shared.example": {"198.51.100.2"},
		"routed.example": {"198.51.100.3"},
	}
	dnsSets := DNSRuleSets(cfg, records)
	if _, ok := dnsSets[blockTag+".json"]; ok {
		t.Fatalf("DNSRuleSets emitted set for Block group %s.json", blockTag)
	}
	if raw := dnsSets[routedTag+".json"]; !bytes.Contains(raw, []byte("198.51.100.2/32")) ||
		!bytes.Contains(raw, []byte("198.51.100.3/32")) ||
		bytes.Contains(raw, []byte("198.51.100.1/32")) {
		t.Fatalf("unexpected routed DNS rule set: %s", raw)
	}

	sets := maps.Clone(out.RuleSets)
	maps.Copy(sets, dnsSets)
	for name, raw := range sets {
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctx := engine.Context(t.Context())
	opts, err := sjson.UnmarshalExtendedContext[option.Options](ctx, out.SingBox)
	if err != nil {
		t.Fatal(err)
	}
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = instance.Close() })
	rules := instance.Router().Rules()
	for _, r := range rules {
		if err := r.Start(); err != nil {
			t.Fatal(err)
		}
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
			if got != tc.want {
				t.Fatalf("route = %q, want %q", got, tc.want)
			}
		})
	}
}
