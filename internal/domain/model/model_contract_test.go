package model_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/require"
)

func TestGroupTargetResolvesOnlyUsableOwnedPin(t *testing.T) {
	tests := []struct {
		name, target, pin string
		member            model.Connection
		want              string
	}{
		{"unpinned_feed", "feed", "", model.Connection{ID: "member", Subscription: "feed"}, "feed"},
		{"unpinned_direct", "direct", "", model.Connection{ID: "member", Subscription: "feed"}, "direct"},
		{"owned_member", "feed", "member", model.Connection{ID: "member", Subscription: "feed"}, "member"},
		{"missing_feed", "removed", "member", model.Connection{ID: "member", Subscription: "removed"}, "block"},
		{"disabled_feed", "paused", "member", model.Connection{ID: "member", Subscription: "paused"}, "block"},
		{"missing_member", "feed", "member", model.Connection{ID: "replacement", Subscription: "feed"}, "block"},
		{"foreign_member", "feed", "member", model.Connection{ID: "member", Subscription: "foreign"}, "block"},
		{"standalone_member", "feed", "member", model.Connection{ID: "member"}, "block"},
		{"disabled_member", "feed", "member", model.Connection{ID: "member", Subscription: "feed", Disabled: true}, "block"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := model.Config{
				Subscriptions: []model.Subscription{{ID: "feed"}, {ID: "foreign"}, {ID: "paused", Disabled: true}},
				Connections:   []model.Connection{{ID: "other-member", Subscription: "feed"}, tt.member},
				Groups: []model.Group{{
					Name: "Video", Target: tt.target, SubscriptionMember: tt.pin,
					Preset: &model.Preset{ID: "video", Version: "v1"},
				}},
			}
			require.Equal(t, tt.want, cfg.GroupTarget(&cfg.Groups[0]))
		})
	}
}

func TestMatchesNDMSProfileExcludesExplicitlyAssignedBlocks(t *testing.T) {
	for _, tt := range []struct {
		name    string
		profile model.NDMSProfile
	}{
		{"assigned", model.NDMSProfile{ID: "scoped"}},
		{"all_groups", model.NDMSProfile{ID: "unassigned", AllGroups: true}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			group := model.Group{Target: model.TargetDirect, NDMSProfiles: []string{"scoped"}}
			require.True(t, group.MatchesNDMSProfile(tt.profile), "the non-block group should match this profile")
			group.Target = model.TargetBlock
			require.False(t, group.MatchesNDMSProfile(tt.profile), "the global block must stay outside the profile's group selection")
		})
	}
}

func TestNDMSRoutingProfilesKeepsLegacyWithEmptyMapping(t *testing.T) {
	cfg := model.Config{
		NDMSPolicy:   "legacy-scope",
		NDMSProfiles: []model.NDMSProfile{},
	}
	want := []model.NDMSProfile{{ID: "legacy-scope", AllGroups: true}}
	got := slices.Collect(cfg.NDMSRoutingProfiles())
	require.Equal(t, want, got, "routing profiles should keep the legacy all-groups profile")
}

func TestSavedWireGuardReportsAllOrdinaryFieldDiagnostics(t *testing.T) {
	cfg := model.Config{Connections: []model.Connection{{
		ID: "tunnel", Type: model.ConnWireGuard,
		WireGuard: &model.WireGuard{
			Address: []string{"192.0.2.10", "192.0.2.11/32", "2001:db8::10"},
			Peer:    model.WGPeer{Endpoint: "peer.example"},
		},
	}}}
	cfg.Defaults()

	err := cfg.Validate()
	require.Error(t, err, "invalid WireGuard fields were accepted")
	got := strings.Split(err.Error(), "\n")
	want := []struct {
		text          string
		requireReason bool
	}{
		{"invalid configuration:", false},
		{`  connection "tunnel": empty private_key`, false},
		{`  connection "tunnel": address "192.0.2.10": `, true},
		{`  connection "tunnel": address "2001:db8::10": `, true},
		{`  connection "tunnel": peer.endpoint: `, true},
		{`  connection "tunnel": empty peer.public_key`, false},
	}
	require.Len(t, got, len(want))
	for i, diagnostic := range want {
		if diagnostic.requireReason {
			reason, ok := strings.CutPrefix(got[i], diagnostic.text)
			require.True(t, ok, "diagnostic %d = %q; want prefix %q", i, got[i], diagnostic.text)
			require.NotEmpty(t, strings.TrimSpace(reason), "diagnostic %d = %q; want nonblank reason after prefix %q", i, got[i], diagnostic.text)
		} else {
			require.Equal(t, diagnostic.text, got[i], "diagnostic %d", i)
		}
	}
}
