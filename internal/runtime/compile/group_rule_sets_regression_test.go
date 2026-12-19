package compile

import (
	"reflect"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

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
	sets, block, routed, geo := groupRuleSets(cfg, "json-rules", "native-assets")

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
	if !reflect.DeepEqual(cfg, input()) {
		t.Fatal("group compilation changed the input")
	}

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
	if !reflect.DeepEqual(cfg, input()) {
		t.Fatal("editing compiled selectors changed the input")
	}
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
			sets, block, routed, geo := groupRuleSets(cfg, "json-rules", "native-assets")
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
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s = %#v\nwant %#v", what, got, want)
	}
}
