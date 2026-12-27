package compile

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/srs"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route/rule"
	sjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNativeRuleSetsAbsentFromLegacyRouting(t *testing.T) {
	cfg, err := model.Parse([]byte(testYAML))
	require.NoError(t, err)
	cfg.Groups = append(cfg.Groups, model.Group{Name: "Disabled", Target: model.TargetDirect, Disabled: true})
	in := Input{Config: cfg, RuleSetDir: "/synthetic/rules"}
	legacy, err := Compile(in)
	require.NoError(t, err)
	cfg.NativeRuleSets = []model.NativeRuleSet{
		{ID: "unused", Name: "Unused", Digest: fmt.Sprintf("%064x", 1)},
		{ID: "disabled", Name: "Disabled", Digest: fmt.Sprintf("%064x", 2)},
	}
	cfg.Groups[len(cfg.Groups)-1].NativeRuleSets = []string{"disabled"}
	require.NoError(t, cfg.Validate())
	got, err := Compile(in)
	require.NoError(t, err, "inactive native sources changed the legacy compiler output")
	require.Equal(t, legacy, got, "inactive native sources changed the legacy compiler output")
}

func TestNativeRuleSetPrioritiesAndScope(t *testing.T) {
	cfg, err := model.Parse([]byte(`
connections:
  - {id: manual, type: link, link: "socks5://203.0.113.1:1080"}
  - {id: native-first, type: link, link: "socks5://203.0.113.2:1080"}
  - {id: native-second, type: link, link: "socks5://203.0.113.3:1080"}
  - {id: geo, type: link, link: "socks5://203.0.113.4:1080"}
  - {id: full, type: link, link: "socks5://203.0.113.5:1080"}
ndms_profiles: [{id: first}, {id: second}]
groups:
  - {name: Disabled, target: direct, disabled: true}
  - {name: Geo first in config, target: geo, countries: [RU]}
  - {name: First native, target: native-first, ndms_profiles: [first]}
  - {name: Explicit after native, target: manual, entries: [manual.example, cache.example], ndms_profiles: [first, second]}
  - {name: Second native, target: native-second, ndms_profiles: [second]}
  - {name: Global block, target: block, entries: [blocked.example]}
networks:
  - {cidr: 192.0.2.0/24, mode: split}
  - {cidr: 198.51.100.0/25, mode: full, target: full}
  - {cidr: 198.51.100.128/25, mode: "off"}
clients:
  - {mac: "02:00:00:00:00:03", ip: 203.0.113.13, mode: split}
  - {mac: "02:00:00:00:00:04", ip: 192.0.2.14, mode: full, target: full}
  - {mac: "02:00:00:00:00:05", ip: 192.0.2.15, mode: "off"}
`))
	require.NoError(t, err)
	dir := t.TempDir()
	item := func(opts option.DefaultHeadlessRule) option.HeadlessRule {
		return option.HeadlessRule{Type: C.RuleTypeDefault, DefaultOptions: opts}
	}
	shared := writeNativeRuleSet(t, dir, "shared",
		item(option.DefaultHeadlessRule{Domain: []string{"ai.google.dev", "manual.example", "blocked.example"}}),
		item(option.DefaultHeadlessRule{DomainSuffix: []string{"native-suffix.example"}}),
		item(option.DefaultHeadlessRule{DomainRegex: []string{`^[a-z0-9-]+\.approved\.azure\.example$`}}),
		item(option.DefaultHeadlessRule{DomainKeyword: []string{"native-keyword"}}),
		item(option.DefaultHeadlessRule{IPCIDR: []string{"198.51.100.10/32", "198.51.100.11/32", "10.0.0.0/8"}}),
		option.HeadlessRule{Type: C.RuleTypeLogical, LogicalOptions: option.LogicalHeadlessRule{Mode: C.LogicalTypeAnd, Rules: []option.HeadlessRule{
			item(option.DefaultHeadlessRule{DomainSuffix: []string{"logic.example"}}),
			item(option.DefaultHeadlessRule{Domain: []string{"skipped.logic.example"}, Invert: true}),
		}}},
	)
	alias := shared
	alias.ID, alias.URL = "alias", "https://files.example/shared.srs"
	extra := writeNativeRuleSet(t, dir, "extra", item(option.DefaultHeadlessRule{Domain: []string{"extra.example"}}))
	cached := map[string][]string{"cache.example": {"198.51.100.10"}}
	dnsFallback := DNSRuleSets(cfg, cached)
	cfg.NativeRuleSets = []model.NativeRuleSet{shared, alias, extra}
	cfg.Groups[2].NativeRuleSets = []string{shared.ID}
	cfg.Groups[4].NativeRuleSets = []string{shared.ID, alias.ID, extra.ID}
	require.NoError(t, cfg.Validate())
	require.False(t, MatchesDomain(cfg, "ai.google.dev"), "native routing changed the DNS matcher")
	require.Equal(t, dnsFallback, DNSRuleSets(cfg, cached), "native routing changed the DNS-to-IP fallback")

	out, err := Compile(Input{
		Config:           cfg,
		RuleSetDir:       dir,
		NativeRuleSetDir: dir,
		NDMSMembers: map[string]string{
			"02:00:00:00:00:01": "first",
			"02:00:00:00:00:02": "second",
		},
		Neighbors: devices.Neighbors{Unique: map[string]devices.ARPBinding{
			"02:00:00:00:00:01": {IP: netip.MustParseAddr("192.0.2.11")},
			"02:00:00:00:00:02": {IP: netip.MustParseAddr("192.0.2.12")},
		}},
	})
	require.NoError(t, err)
	maps.Copy(out.RuleSets, dnsFallback)
	out.RuleSets["geoip-ru.json"] = CountryRuleSet([]netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")})
	for name, raw := range out.RuleSets {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), raw, 0o600))
	}
	ctx := engine.Context(t.Context())
	opts, err := sjson.UnmarshalExtendedContext[option.Options](ctx, out.SingBox)
	require.NoError(t, err)
	paths := map[string]int{}
	for _, set := range opts.Route.RuleSet {
		if set.Type == C.RuleSetTypeLocal && set.Format == C.RuleSetFormatBinary {
			paths[set.LocalOptions.Path]++
		}
	}
	require.Equal(t, map[string]int{
		model.NativeRuleSetPath(dir, shared.Digest): 1,
		model.NativeRuleSetPath(dir, extra.Digest):  1,
	}, paths, "expected one local binary declaration per used digest")
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	require.NoError(t, err)
	t.Cleanup(func() { _ = instance.Close() })
	rules := instance.Router().Rules()
	for _, r := range rules {
		require.NoError(t, r.Start())
	}

	const ordinary, otherDest = "192.0.2.20", "203.0.113.20"
	for _, tc := range []struct{ name, source, dest, host, outbound string }{
		{"explicit beats native", ordinary, otherDest, "manual.example", "manual"},
		{"DNS fallback beats native and Geo", ordinary, "198.51.100.10", "", "manual"},
		{"DNS fallback still requires no domain", ordinary, "198.51.100.10", "unrelated.example", "native-first"},
		{"native CIDR beats Geo", ordinary, "198.51.100.11", "", "native-first"},
		{"Geo still follows native", ordinary, "198.51.100.12", "", "geo"},
		{"exact uses first configured native group", ordinary, otherDest, "ai.google.dev", "native-first"},
		{"no subdomain expansion", ordinary, otherDest, "unlisted.ai.google.dev", "direct"},
		{"suffix", ordinary, otherDest, "host.native-suffix.example", "native-first"},
		{"regex", ordinary, otherDest, "test.approved.azure.example", "native-first"},
		{"unrelated Azure", ordinary, otherDest, "test.azure.example", "direct"},
		{"keyword", ordinary, otherDest, "www.native-keyword.example", "native-first"},
		{"logical and", ordinary, otherDest, "allowed.logic.example", "native-first"},
		{"logical invert", ordinary, otherDest, "skipped.logic.example", "direct"},
		{"client Split without a network", "203.0.113.13", otherDest, "ai.google.dev", "native-first"},
		{"NDMS first policy", "192.0.2.11", otherDest, "ai.google.dev", "native-first"},
		{"NDMS second reuses source, not first target", "192.0.2.12", otherDest, "ai.google.dev", "native-second"},
		{"second attached source is an alternative", "192.0.2.12", otherDest, "extra.example", "native-second"},
		{"NDMS cannot match unassigned native group", "192.0.2.11", otherDest, "extra.example", "direct"},
		{"outside sources do not match native", "203.0.113.99", otherDest, "allowed.logic.example", "direct"},
		{"client Full overrides split network", "192.0.2.14", otherDest, "ai.google.dev", "full"},
		{"client Off overrides split network", "192.0.2.15", otherDest, "ai.google.dev", "direct"},
		{"network Full unchanged", "198.51.100.25", otherDest, "ai.google.dev", "full"},
		{"network Off unchanged", "198.51.100.200", otherDest, "ai.google.dev", "direct"},
		{"private direct beats native", ordinary, "10.0.0.10", "ai.google.dev", "direct"},
		{"global block beats native", ordinary, otherDest, "blocked.example", "reject"},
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
			require.Equal(t, tc.outbound, got, "route")
		})
	}
}

func writeNativeRuleSet(t *testing.T, dir, id string, rules ...option.HeadlessRule) model.NativeRuleSet {
	t.Helper()
	var data bytes.Buffer
	require.NoError(t, srs.Write(&data, option.PlainRuleSet{Rules: rules}, C.RuleSetVersion3))
	digest := fmt.Sprintf("%x", sha256.Sum256(data.Bytes()))
	path := model.NativeRuleSetPath(dir, digest)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, data.Bytes(), 0o600))
	return model.NativeRuleSet{ID: id, Name: id, Digest: digest}
}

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

func TestGroupRuleSetsPreserveDeclarationAndRoutingOrder(t *testing.T) {
	const (
		firstDigest  = "1111111111111111111111111111111111111111111111111111111111111111"
		secondDigest = "2222222222222222222222222222222222222222222222222222222222222222"
		firstNative  = "native-srs-" + firstDigest
		secondNative = "native-srs-" + secondDigest
		sharedDNS    = "dns-f717b6ccd267593e"
		staleDNS     = "dns-7099969653414600"
		nativeDNS    = "dns-988c689e82de6043"
	)
	input := func() *model.Config {
		pinned := model.Group{
			Name: "dupe", Target: "feed", SubscriptionMember: "pinned",
			Entries:         []string{"MIXED.example", "198.51.100.19/24", "repeat.example", "mixed.example", "disabled.example", "invalid/entry"},
			DisabledEntries: []string{"DISABLED.example"},
		}
		first, second := pinned, pinned
		first.NativeRuleSets = []string{"two", "one", "alias-two"}
		second.NativeRuleSets = []string{"one", "two"}
		return &model.Config{
			Subscriptions: []model.Subscription{{ID: "feed"}},
			Connections:   []model.Connection{{ID: "pinned", Subscription: "feed"}},
			NativeRuleSets: []model.NativeRuleSet{
				{ID: "one", Digest: firstDigest}, {ID: "two", Digest: secondDigest}, {ID: "alias-two", Digest: secondDigest},
			},
			OpenWrtScope: &model.OpenWrtScope{Group: "scoped"},
			Groups: []model.Group{
				{Name: "geo route", Target: "direct", Countries: []string{"US", "CA", "us", "DE"}, DisabledCountries: []string{"de"},
					Categories: []string{"Z-LABEL", "A-LABEL", "HIDDEN"}, DisabledCategories: []string{"hidden"}, Except: true},
				first,
				second,
				{Name: "geo block", Target: "block", Countries: []string{"CA", "GB"}, Categories: []string{"Z-LABEL"}},
				{Name: "block", Target: "block", Entries: []string{"blocked.example"}},
				{Name: "stale", Target: "feed", SubscriptionMember: "gone", Entries: []string{"203.0.113.4"}},
				{Name: "native only", Target: "direct", Entries: []string{"invalid/entry"}, NativeRuleSets: []string{"one"}},
				{Name: "disabled", Target: "direct", Entries: []string{"disabled.example"}, Disabled: true},
				{Name: "scoped", Target: "direct", Entries: []string{"scoped.example"}},
				{Name: "empty geo", Target: "block", Countries: []string{"FR"}, DisabledCountries: []string{"fr"}, Except: true},
			},
		}
	}
	cfg := input()
	sets, block, routed, geo := groupRuleSets(cfg, "json-rules", "json-rules", "native-assets")

	source := func(tag string) obj {
		return obj{"type": "local", "tag": tag, "format": "source", "path": "json-rules/" + tag + ".json"}
	}
	manual := func(tag string) obj {
		return obj{"type": "inline", "tag": tag, "rules": []obj{{
			"domain_suffix": []string{"mixed.example", "repeat.example", "mixed.example"},
			"ip_cidr":       []string{"198.51.100.0/24"},
		}}}
	}
	wantSets := []obj{
		source("geoip-us"), source("geoip-ca"), source("geocat-z-label"), source("geocat-a-label"),
		manual("group-1"), manual("group-2"), source("geoip-gb"),
		{"type": "inline", "tag": "group-4", "rules": []obj{{"domain_suffix": []string{"blocked.example"}}}},
		{"type": "inline", "tag": "group-5", "rules": []obj{{"ip_cidr": []string{"203.0.113.4/32"}}}},
		source(sharedDNS),
		{"type": "local", "tag": secondNative, "format": "binary", "path": "native-assets/" + secondDigest + ".srs"},
		{"type": "local", "tag": firstNative, "format": "binary", "path": "native-assets/" + firstDigest + ".srs"},
		source(staleDNS), source(nativeDNS),
	}
	wantBlock := []groupSet{
		{tags: []string{"group-4"}, target: "block", group: 4},
		{tags: []string{"geoip-ca", "geoip-gb", "geocat-z-label"}, target: "block", group: 3},
	}
	wantRouted := []groupSet{
		{tags: []string{"group-1"}, target: "pinned", group: 1},
		{tags: []string{"group-2"}, target: "pinned", group: 2},
		{tags: []string{"group-5"}, target: "block", group: 5},
		{tags: []string{sharedDNS}, target: "pinned", group: 1, dns: true},
		{tags: []string{sharedDNS}, target: "pinned", group: 2, dns: true},
		{tags: []string{staleDNS}, target: "block", group: 5, dns: true},
		{tags: []string{nativeDNS}, target: "direct", group: 6, dns: true},
		{tags: []string{secondNative, firstNative}, target: "pinned", group: 1, native: true},
		{tags: []string{firstNative, secondNative}, target: "pinned", group: 2, native: true},
		{tags: []string{firstNative}, target: "direct", group: 6, native: true},
		{tags: []string{"geoip-us", "geoip-ca", "geoip-us", "geocat-z-label", "geocat-a-label"}, target: "direct", group: 0, invert: true},
	}
	wantGeo := geoCodes{countries: []string{"CA", "GB", "US"}, categories: []string{"A-LABEL", "Z-LABEL"}}

	assertGroupRuleSetOutput(t, "declarations", sets, wantSets)
	assertGroupRuleSetOutput(t, "global block matches", block, wantBlock)
	assertGroupRuleSetOutput(t, "split-route matches", routed, wantRouted)
	assertGroupRuleSetOutput(t, "geo request lists", geo, wantGeo)
	require.Equal(t, input(), cfg, "group compilation changed the input")

	// Both compilation and downstream consumers may reorder the output they
	// own without changing persisted selectors or another group's matches.
	sets[4]["rules"].([]obj)[0]["domain_suffix"].([]string)[0] = "edited.example"
	assertGroupRuleSetOutput(t, "duplicate group's declaration after output edit", sets[5], wantSets[5])
	routed[3].tags[0] = "edited-dns"
	routed[7].tags[0] = "edited-native"
	geo.countries[0] = "ZZ"
	geo.categories[0] = "EDITED"
	assertGroupRuleSetOutput(t, "duplicate group's DNS match after output edit", routed[4], wantRouted[4])
	assertGroupRuleSetOutput(t, "duplicate group's native match after output edit", routed[8], wantRouted[8])
	require.Equal(t, input(), cfg, "editing compiled selectors changed the input")
}

func TestGroupRuleSetsCompileOnlyEligibleCompleteUDPSelectors(t *testing.T) {
	cfg := &model.Config{Groups: []model.Group{
		{Name: "udp", Target: "direct", UDPPorts: []string{"5443-5445", "123", "5443-5445"}, Entries: []string{"ignored.example"}},
		{Name: "malformed UDP", Target: "direct", UDPPorts: []string{"5353", "nope", "5555"}},
		{Name: "global UDP block", Target: "block", UDPPorts: []string{"5053"}},
	}}
	for _, mode := range []model.InterceptMode{model.InterceptTProxy, model.InterceptRedirect} {
		t.Run(string(mode), func(t *testing.T) {
			cfg.Intercept.Mode = mode
			sets, block, routed, geo := groupRuleSets(cfg, "json-rules", "json-rules", "native-assets")
			var wantSets []obj
			var wantRouted []groupSet
			if mode == model.InterceptTProxy {
				wantSets = []obj{{
					"type": "inline", "tag": "group-0",
					"rules": []obj{{"network": "udp", "port_range": []string{"5443:5445", "123:123", "5443:5445"}}},
				}}
				wantRouted = []groupSet{{tags: []string{"group-0"}, target: "direct", group: 0}}
			}
			assertGroupRuleSetOutput(t, "UDP declarations", sets, wantSets)
			assertGroupRuleSetOutput(t, "UDP split-route matches", routed, wantRouted)
			assertGroupRuleSetOutput(t, "UDP global block matches", block, []groupSet(nil))
			assertGroupRuleSetOutput(t, "UDP geo request lists", geo, geoCodes{})
		})
	}
}

func assertGroupRuleSetOutput(t *testing.T, what string, got, want any) {
	t.Helper()
	require.Equal(t, want, got, "%s", what)
}
