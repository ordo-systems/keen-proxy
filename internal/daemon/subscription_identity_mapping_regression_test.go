package daemon

import (
	"slices"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/subscription"
)

func TestConnectionRotationKeyKeepsPortRangeIdentity(t *testing.T) {
	raw := func(label, ports string) model.Connection {
		return model.Connection{Type: model.ConnSingBox, Outbound: map[string]any{
			"type": "hysteria2", "server": "edge.invalid", "server_ports": []string{ports}, "tag": label,
		}}
	}
	old := connectionRotationKey(raw("old label", "443:445"))
	if old == "" {
		t.Fatal("configured port range has no rotation identity")
	}
	t.Run("label_only", func(t *testing.T) {
		if got := connectionRotationKey(raw("new label", "443:445")); got != old {
			t.Fatal("changing the display tag changed the rotation identity")
		}
	})
	t.Run("changed_port_range", func(t *testing.T) {
		if got := connectionRotationKey(raw("old label", "443:446")); got == "" || got == old {
			t.Fatal("changing the port range did not produce a distinct rotation identity")
		}
	})
}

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
			next, changed := stageRefreshedConfig(cfg, "feed", tt.servers)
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
