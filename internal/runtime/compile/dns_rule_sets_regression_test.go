package compile

import (
	"slices"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestDNSRuleSetsArtifactBytes(t *testing.T) {
	first := model.Group{
		Name: "first", Target: "direct",
		Entries:         []string{"*.cache.test", "deep.cache.test", "alias.test", "gone.test", "# comment", "192.0.2.0/24"},
		DisabledEntries: []string{"gone.test"},
	}
	peer := model.Group{Name: "peer", Target: "vpn", Entries: []string{"cache.test", "peer.test"}}
	cfg := &model.Config{
		OpenWrtScope: &model.OpenWrtScope{Group: "scope"},
		Groups: []model.Group{
			{Name: "scope", Target: "vpn", Entries: []string{"cache.test"}},
			first,
			{Name: "off", Target: "direct", Entries: []string{"cache.test"}, Disabled: true},
			{Name: "block", Target: "block", Entries: []string{"cache.test"}},
			{Name: "geo", Target: "vpn", Entries: []string{"cache.test"}, Categories: []string{"demo"}},
			peer,
			{Name: "udp", Target: "vpn", UDPPorts: []string{"3478"}},
			first, // Repeated group identity still owns just one file.
		},
	}
	records := map[string][]string{
		"cache.test":          {"203.0.113.2", "203.0.113.10", "203.0.113.2", "::ffff:203.0.113.6", "2001:db8::1", "bad"},
		"x.deep.cache.test":   {"203.0.113.10", "203.0.113.3"},
		"alias.test":          {"192.0.2.1", "203.0.113.2", "203.0.113.10"},
		"name.peer.test":      {"198.51.100.5"},
		"gone.test":           {"198.51.100.6"},
		"notcache.test":       {"198.51.100.7"},
		"x.Cache.test":        {"198.51.100.8"},
		"x.cache.test.":       {"198.51.100.9"},
		`escaped\.cache.test`: {"203.0.113.4"}, // The legacy artifact lookup cuts raw bytes at each dot.
	}
	want := map[string]string{
		DomainTag(first) + ".json": `{"rules":[{"ip_cidr":["192.0.2.1/32","203.0.113.10/32","203.0.113.2/32","203.0.113.3/32","203.0.113.4/32"]}],"version":3}`,
		DomainTag(peer) + ".json":  `{"rules":[{"ip_cidr":["198.51.100.5/32","203.0.113.10/32","203.0.113.2/32","203.0.113.3/32","203.0.113.4/32"]}],"version":3}`,
	}
	check := func() {
		t.Helper()
		got := DNSRuleSets(cfg, records)
		if len(got) != len(want) {
			t.Fatalf("got %d artifacts, want %d", len(got), len(want))
		}
		for name, raw := range want {
			if string(got[name]) != raw {
				t.Errorf("%s = %s, want %s", name, got[name], raw)
			}
		}
	}
	check()
	slices.Reverse(cfg.Groups)
	slices.Reverse(records["cache.test"])
	check()
}

func TestDNSRuleSetsDoesNotReuseRecordHits(t *testing.T) {
	first := model.Group{Name: "first", Target: "direct", Entries: []string{"first.test"}}
	second := model.Group{Name: "second", Target: "direct", Entries: []string{"second.test"}}
	got := DNSRuleSets(&model.Config{Groups: []model.Group{first, second}}, map[string][]string{
		"first.test":  {"192.0.2.1"},
		"second.test": {"198.51.100.1"},
	})
	// Whichever record is visited second, its address must not leak into the earlier record's file.
	want := map[string]string{
		DomainTag(first) + ".json":  `{"rules":[{"ip_cidr":["192.0.2.1/32"]}],"version":3}`,
		DomainTag(second) + ".json": `{"rules":[{"ip_cidr":["198.51.100.1/32"]}],"version":3}`,
	}
	if len(got) != len(want) {
		t.Fatalf("got %d artifacts, want %d", len(got), len(want))
	}
	for name, raw := range want {
		if string(got[name]) != raw {
			t.Errorf("%s = %s, want %s", name, got[name], raw)
		}
	}
}

func TestDNSRuleSetsEmptyArtifacts(t *testing.T) {
	for _, cfg := range []*model.Config{
		{},
		{Groups: []model.Group{}},
		{Groups: []model.Group{{Disabled: true, Entries: []string{"cache.test"}}}},
	} {
		if got := DNSRuleSets(cfg, nil); got == nil || len(got) != 0 {
			t.Fatalf("got %#v, want a non-nil empty artifact map", got)
		}
	}

	const want = `{"rules":[{"ip_cidr":["255.255.255.255/32"]}],"version":3}`
	for _, entry := range []string{"cache.test", "192.0.2.0/24"} {
		g := model.Group{Name: entry, Target: "direct", Entries: []string{entry}}
		cfg := &model.Config{Groups: []model.Group{g}}
		name := DomainTag(g) + ".json"
		for _, records := range []map[string][]string{
			nil, {}, {"cache.test": nil}, {"cache.test": {}}, {"other.test": {"203.0.113.1"}},
		} {
			got := DNSRuleSets(cfg, records)
			if len(got) != 1 || string(got[name]) != want {
				t.Errorf("entry %q, records %v: got %d artifacts, %s = %s, want one with %s",
					entry, records, len(got), name, got[name], want)
			}
		}
	}
}

func TestDNSRuleSetsOutputOwnership(t *testing.T) {
	first := model.Group{Name: "first", Target: "direct", Entries: []string{"cache.test"}}
	second := model.Group{Name: "second", Target: "direct", Entries: []string{"cache.test"}}
	cfg := &model.Config{Groups: []model.Group{first, second}}
	records := map[string][]string{"cache.test": {"203.0.113.2", "203.0.113.1"}}
	a, b := DNSRuleSets(cfg, records), DNSRuleSets(cfg, records)
	key, peer := DomainTag(first)+".json", DomainTag(second)+".json"
	const want = `{"rules":[{"ip_cidr":["203.0.113.1/32","203.0.113.2/32"]}],"version":3}`
	if string(a[key]) != want {
		t.Fatalf("%s = %s, want %s", key, a[key], want)
	}
	a[key][0] = '!'
	delete(a, key)
	if string(a[peer]) != want || string(b[key]) != want || string(b[peer]) != want {
		t.Errorf("editing one file changed a peer or subsequent result: peer %s, subsequent %s / %s", a[peer], b[key], b[peer])
	}
	if got := DNSRuleSets(cfg, records); string(got[key]) != want || string(got[peer]) != want {
		t.Errorf("editing an earlier result changed a later result: %s / %s", got[key], got[peer])
	}
	if !slices.Equal(records["cache.test"], []string{"203.0.113.2", "203.0.113.1"}) {
		t.Errorf("cache input addresses changed: %v", records)
	}
}
