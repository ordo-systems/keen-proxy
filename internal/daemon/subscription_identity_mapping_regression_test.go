package daemon

import (
	"slices"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/subscription"
	"github.com/ordo-systems/keen-proxy/internal/subscription/members"
)

func TestLegacyJSONMixedBatchPreservesManualOrder(t *testing.T) {
	const ambiguousID = "feed-1020304050607080"
	const stableID = "feed-m-stable"
	profile := func(host, network string) map[string]any {
		out := map[string]any{"type": "socks", "server": host + ".invalid", "server_port": 1080}
		if network != "" {
			out["network"] = network
		}
		return out
	}
	member := func(id, host string, disabled bool) model.Connection {
		return model.Connection{ID: id, Name: host, Type: model.ConnSingBox, Subscription: "feed", Outbound: profile(host, ""), Disabled: disabled}
	}
	cfg := legacyFeedConfig(t, legacyFeedIDOne,
		member(legacyFeedIDOne, "primary", false),
		member(legacyFeedIDTwo, "backup", false),
		member(ambiguousID, "ambiguous", true),
		member(stableID, "stable", false),
	)
	cfg.Subscriptions[0].ManualBackups = []string{legacyFeedIDTwo, ambiguousID, stableID}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("invalid manual order fixture: %v", err)
	}
	provided := []subscription.Server{
		{Name: "stable", Outbound: profile("stable", "")},
		{Name: "ambiguous TCP", Outbound: profile("ambiguous", "tcp")},
		{Name: "primary", Outbound: profile("primary", "tcp")},
		{Name: "ambiguous UDP", Outbound: profile("ambiguous", "udp")},
		{Name: "backup", Outbound: profile("backup", "udp")},
	}
	reversed := slices.Clone(provided)
	slices.Reverse(reversed)
	for _, tt := range []struct {
		name    string
		servers []subscription.Server
	}{{"original_feed_order", provided}, {"reversed_feed_order", reversed}} {
		t.Run(tt.name, func(t *testing.T) {
			next, changed := members.Refresh(cfg, "feed", tt.servers)
			if !changed || len(next.Connections) != 5 {
				t.Fatalf("refresh changed=%t, member count=%d; want true and five members", changed, len(next.Connections))
			}
			byName := make(map[string]model.Connection)
			byID := make(map[string]string)
			for _, cn := range next.Connections {
				byName[cn.Name], byID[cn.ID] = cn, cn.Name
			}
			requireOpaqueFeedMemberID(t, byName["primary"].ID, legacyFeedIDOne)
			requireOpaqueFeedMemberID(t, byName["backup"].ID, legacyFeedIDTwo)
			if got := byName["stable"].ID; got != stableID {
				t.Fatalf("exact match lost its ID: got %q, want %q", got, stableID)
			}
			for _, name := range []string{"ambiguous TCP", "ambiguous UDP"} {
				if cn, ok := byName[name]; !ok || cn.Disabled {
					t.Errorf("%s missing or inherited disabled intent from the ambiguous legacy profile", name)
				}
			}
			sub := next.Subscriptions[0]
			if selected := byID[sub.Selected]; selected != "primary" || sub.SelectionRequired {
				t.Errorf("selected=%q, selection required=%t; want primary without re-selection", selected, sub.SelectionRequired)
			}
			var backups []string
			for _, id := range sub.ManualBackups {
				backups = append(backups, byID[id])
			}
			if want := []string{"backup", "stable"}; !slices.Equal(backups, want) {
				t.Errorf("manual backup names=%q, want %q", backups, want)
			}
		})
	}
}

func TestRotationDoesNotCopyIntentFromStrongerMatches(t *testing.T) {
	const selectedID = "feed-m-exact"
	raw := func(host, sample string) map[string]any {
		return map[string]any{"type": "socks", "server": host, "server_port": 1080, "password": sample}
	}
	cfg := legacyFeedConfig(t, selectedID,
		model.Connection{ID: selectedID, Type: model.ConnSingBox, Subscription: "feed", Disabled: true,
			Outbound: raw("exact.invalid", "fixture-old")},
		model.Connection{ID: legacyFeedIDOne, Type: model.ConnSingBox, Subscription: "feed", Disabled: true,
			Outbound: raw("legacy.invalid", "fixture-old")},
	)
	cfg.Subscriptions[0].ManualBackups = []string{legacyFeedIDOne}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("invalid manual feed fixture: %v", err)
	}
	upgraded := raw("legacy.invalid", "fixture-old")
	upgraded["network"] = "tcp"
	next, changed := members.Refresh(cfg, "feed", []subscription.Server{
		{Name: "new exact sibling", Outbound: raw("exact.invalid", "fixture-new")},
		{Name: "upgraded legacy", Outbound: upgraded},
		{Name: "retained exact", Outbound: raw("exact.invalid", "fixture-old")},
		{Name: "new legacy sibling", Outbound: raw("legacy.invalid", "fixture-new")},
	})
	if !changed || len(next.Connections) != 4 {
		t.Fatalf("refresh changed=%t, member count=%d; want true and four members", changed, len(next.Connections))
	}
	members := make(map[string]model.Connection)
	for _, cn := range next.Connections {
		members[cn.Name] = cn
	}
	for _, name := range []string{"new exact sibling", "new legacy sibling"} {
		cn, ok := members[name]
		if !ok {
			t.Fatalf("%s was not materialized", name)
		}
		if cn.Disabled {
			t.Fatalf("%s inherited disabled intent", name)
		}
	}
	exact := members["retained exact"]
	legacy := members["upgraded legacy"]
	if exact.ID != selectedID || !exact.Disabled {
		t.Error("exact profile lost its ID or disabled flag")
	}
	requireOpaqueFeedMemberID(t, legacy.ID, legacyFeedIDOne)
	if !legacy.Disabled {
		t.Error("matched legacy upgrade lost its disabled flag")
	}
	if sub := next.Subscriptions[0]; sub.Selected != selectedID || sub.SelectionRequired ||
		!slices.Equal(sub.ManualBackups, []string{legacy.ID}) {
		t.Error("manual pin or backup moved away from its stronger match")
	}
}
