package compile

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"sort"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/route/rule"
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
	g := model.Group{Name: "same", Target: "direct", Entries: []string{"example.com"}}
	cfg := &model.Config{Groups: []model.Group{g, g}}
	sets, _, _, _ := groupRuleSets(cfg, t.TempDir(), "")
	seen := map[string]bool{}
	for _, set := range sets {
		tag := set["tag"].(string)
		if seen[tag] {
			t.Fatal("duplicate tag", tag)
		}
		seen[tag] = true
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
		if g.Disabled || g.IsGeo() {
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
		{Name: "also", Target: "block", Entries: []string{"example.com", "other.test"}},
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
