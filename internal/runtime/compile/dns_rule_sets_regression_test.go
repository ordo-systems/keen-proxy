package compile

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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
		require.Len(t, got, len(want))
		for name, raw := range want {
			assert.Equal(t, raw, string(got[name]), "%s", name)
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
	require.Len(t, got, len(want))
	for name, raw := range want {
		assert.Equal(t, raw, string(got[name]), "%s", name)
	}
}

func TestDNSRuleSetsEmptyArtifacts(t *testing.T) {
	for _, cfg := range []*model.Config{
		{},
		{Groups: []model.Group{}},
		{Groups: []model.Group{{Disabled: true, Entries: []string{"cache.test"}}}},
	} {
		got := DNSRuleSets(cfg, nil)
		require.NotNil(t, got, "want a non-nil empty artifact map")
		require.Empty(t, got, "want a non-nil empty artifact map")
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
			assert.Len(t, got, 1, "entry %q, records %v", entry, records)
			assert.Equal(t, want, string(got[name]), "entry %q, records %v: %s", entry, records, name)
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
	require.Equal(t, want, string(a[key]), "%s", key)
	a[key][0] = '!'
	delete(a, key)
	assert.Equal(t, want, string(a[peer]), "editing one file changed a peer result")
	assert.Equal(t, want, string(b[key]), "editing one file changed a subsequent result")
	assert.Equal(t, want, string(b[peer]), "editing one file changed a subsequent result")
	got := DNSRuleSets(cfg, records)
	assert.Equal(t, want, string(got[key]), "editing an earlier result changed a later result")
	assert.Equal(t, want, string(got[peer]), "editing an earlier result changed a later result")
	assert.Equal(t, []string{"203.0.113.2", "203.0.113.1"}, records["cache.test"], "cache input addresses changed")
}
