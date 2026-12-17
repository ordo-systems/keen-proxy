package daemon

import (
	"slices"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/subscription"
)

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
	next, changed := stageRefreshedConfig(cfg, "feed", []subscription.Server{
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

func TestCarryRotationIntentSkipsUniqueExactRemap(t *testing.T) {
	const oldID = "feed-m-existing"
	const newID = "feed-m-replacement"
	member := func(id, sample string, disabled bool) model.Connection {
		return model.Connection{ID: id, Type: model.ConnSingBox, Subscription: "feed", Disabled: disabled,
			Outbound: map[string]any{"type": "socks", "server": "fixture.invalid", "server_port": 1080, "password": sample}}
	}
	old := map[string]model.Connection{oldID: member(oldID, "fixture-old", true)}
	for _, tt := range []struct {
		name       string
		fresh      model.Connection
		exact      bool
		wantRemaps [][2]string
	}{
		{name: "unique_exact", fresh: member(oldID, "fixture-old", true), exact: true},
		{name: "unique_rotation", fresh: member(newID, "fixture-new", false), wantRemaps: [][2]string{{oldID, newID}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fresh := []model.Connection{tt.fresh}
			var remaps [][2]string
			carryRotationIntent(old, fresh, []bool{tt.exact}, nil, func(from, to string) {
				remaps = append(remaps, [2]string{from, to})
			})
			if !slices.Equal(remaps, tt.wantRemaps) {
				t.Fatalf("rotation remaps = %q, want %q", remaps, tt.wantRemaps)
			}
			if fresh[0].ID != tt.fresh.ID || !fresh[0].Disabled {
				t.Error("rotation changed the member ID or lost its disabled flag")
			}
		})
	}
}
