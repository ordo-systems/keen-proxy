package members

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Legacy builds persisted member IDs as subID-<16 hex digits of the unkeyed
// profile digest. These fixed values model a config written before opaque IDs.
const (
	legacyFeedIDOne = "feed-0011223344556677"
	legacyFeedIDTwo = "feed-8899aabbccddeeff"
)

// legacyFeedConfig builds a validated manual feed with the persisted legacy
// shape exercised by identity refresh tests.
func legacyFeedConfig(t *testing.T, selected string, members ...model.Connection) *model.Config {
	t.Helper()
	cfg := &model.Config{
		Subscriptions: []model.Subscription{{
			ID:       "feed",
			Name:     "Provider",
			URL:      "https://provider.example/sub",
			Mode:     model.SubscriptionManual,
			Selected: selected,
		}},
		Connections: members,
	}
	cfg.Defaults()
	require.NoError(t, cfg.Validate(), "legacy fixture is not a valid model")
	return cfg
}

// requireOpaqueFeedMemberID relies on hasOpaqueMemberID for the nonempty
// prefix and suffix, then rejects reused IDs and legacy digest embedding.
func requireOpaqueFeedMemberID(t *testing.T, id, oldID string) {
	t.Helper()
	require.True(t, hasOpaqueMemberID(id), "member ID %q is not an opaque feed member ID", id)
	require.NotEqual(t, oldID, id, "member ID %q was not replaced", id)
	if digest := strings.TrimPrefix(oldID, "feed-"); len(digest) == 16 && digest != oldID {
		require.NotContains(t, id, digest, "member ID %q embeds the legacy digest %q", id, digest)
	}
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
	require.NoError(t, cfg.Validate(), "invalid manual order fixture")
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
			next, changed := Refresh(cfg, "feed", tt.servers)
			require.True(t, changed)
			require.Len(t, next.Connections, 5)
			byName := make(map[string]model.Connection)
			byID := make(map[string]string)
			for _, cn := range next.Connections {
				byName[cn.Name], byID[cn.ID] = cn, cn.Name
			}
			requireOpaqueFeedMemberID(t, byName["primary"].ID, legacyFeedIDOne)
			requireOpaqueFeedMemberID(t, byName["backup"].ID, legacyFeedIDTwo)
			require.Equal(t, stableID, byName["stable"].ID, "exact match lost its ID")
			for _, name := range []string{"ambiguous TCP", "ambiguous UDP"} {
				cn, ok := byName[name]
				if assert.True(t, ok, "%s missing", name) {
					assert.False(t, cn.Disabled, "%s inherited disabled intent from the ambiguous legacy profile", name)
				}
			}
			sub := next.Subscriptions[0]
			assert.Equal(t, "primary", byID[sub.Selected])
			assert.False(t, sub.SelectionRequired)
			var backups []string
			for _, id := range sub.ManualBackups {
				backups = append(backups, byID[id])
			}
			assert.Equal(t, []string{"backup", "stable"}, backups)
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
	require.NoError(t, cfg.Validate(), "invalid manual feed fixture")
	upgraded := raw("legacy.invalid", "fixture-old")
	upgraded["network"] = "tcp"
	next, changed := Refresh(cfg, "feed", []subscription.Server{
		{Name: "new exact sibling", Outbound: raw("exact.invalid", "fixture-new")},
		{Name: "upgraded legacy", Outbound: upgraded},
		{Name: "retained exact", Outbound: raw("exact.invalid", "fixture-old")},
		{Name: "new legacy sibling", Outbound: raw("legacy.invalid", "fixture-new")},
	})
	require.True(t, changed)
	require.Len(t, next.Connections, 4)
	members := make(map[string]model.Connection)
	for _, cn := range next.Connections {
		members[cn.Name] = cn
	}
	for _, name := range []string{"new exact sibling", "new legacy sibling"} {
		cn, ok := members[name]
		require.True(t, ok, "%s was not materialized", name)
		require.False(t, cn.Disabled, "%s inherited disabled intent", name)
	}
	exact := members["retained exact"]
	legacy := members["upgraded legacy"]
	assert.Equal(t, selectedID, exact.ID, "exact profile lost its ID")
	assert.True(t, exact.Disabled, "exact profile lost its disabled flag")
	requireOpaqueFeedMemberID(t, legacy.ID, legacyFeedIDOne)
	assert.True(t, legacy.Disabled, "matched legacy upgrade lost its disabled flag")
	sub := next.Subscriptions[0]
	assert.Equal(t, selectedID, sub.Selected, "manual pin moved away from its stronger match")
	assert.False(t, sub.SelectionRequired, "manual pin moved away from its stronger match")
	assert.Equal(t, []string{legacy.ID}, sub.ManualBackups, "manual backup moved away from its stronger match")
}

func TestStageRefreshedConfigLegacyJSONHysteriaOptions(t *testing.T) {
	const profile = `{"type":"hysteria2","server":"edge.example","server_port":443,"server_ports":["443:444"],"hop_interval":"5s","password":"one"`
	for key, value := range map[string]string{"hop_interval_max": "10s", "bbr_profile": "standard"} {
		t.Run(key, func(t *testing.T) {
			old, err := subscription.Parse([]byte(`[` + profile + `}]`))
			require.NoError(t, err)
			cfg := legacyFeedConfig(t, legacyFeedIDOne, model.Connection{
				ID: legacyFeedIDOne, Name: "Edge", Subscription: "feed", Type: model.ConnSingBox, Outbound: old[0].Outbound,
			})
			servers, err := subscription.Parse(fmt.Appendf(nil, `[%s,%q:%q}]`, profile, key, value))
			require.NoError(t, err)
			next, _ := Refresh(cfg, "feed", servers)
			sub := next.SubscriptionByID("feed")
			require.False(t, sub.SelectionRequired, "newly retained option lost the legacy selection")
			require.Equal(t, next.Connections[0].ID, sub.Selected, "newly retained option lost the legacy selection")
			assert.Equal(t, value, next.Connections[0].Outbound[key], "newly retained option %q", key)
		})
	}
}

func TestStageRefreshedConfigLegacyJSONRejectsAmbiguousIntent(t *testing.T) {
	const profile = `{"type":"socks","server":"edge.example","server_port":1080,"password":"one"`
	const tcp = profile + `,"network":"tcp"}`
	const udp = profile + `,"network":"udp"}`
	for _, tc := range []struct {
		name        string
		oldID       string
		oldSiblings string
		newProfiles string
	}{
		{"two newly distinct variants", legacyFeedIDOne, "", tcp + `,` + udp},
		{"variant alongside old shape", legacyFeedIDOne, "", tcp + `,` + profile + `}`},
		{"already materialized sibling", legacyFeedIDOne, `,` + tcp, udp},
		{"ordinary opaque profile update", "feed-m-base", "", tcp},
		{"ambiguous upgrade and credential rotation", legacyFeedIDOne, "", tcp + `,` + udp + `,` + strings.Replace(profile, `"one"`, `"two"`, 1) + `}`},
		{"unverified credential change", legacyFeedIDOne, "", strings.Replace(tcp, `"one"`, `"two"`, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, err := subscription.Parse([]byte(`[` + profile + `}` + tc.oldSiblings + `]`))
			require.NoError(t, err)
			members := []model.Connection{{
				ID: tc.oldID, Name: "Selected", Subscription: "feed", Type: model.ConnSingBox, Outbound: old[0].Outbound, Disabled: true,
			}}
			if len(old) == 2 {
				members = append(members, model.Connection{
					ID: "feed-m-tcp", Name: "TCP", Subscription: "feed", Type: model.ConnSingBox, Outbound: old[1].Outbound,
				})
			}
			cfg := legacyFeedConfig(t, tc.oldID, members...)
			servers, err := subscription.Parse([]byte(`[` + tc.newProfiles + `]`))
			require.NoError(t, err)
			next, _ := Refresh(cfg, "feed", servers)
			sub := next.SubscriptionByID("feed")
			assert.Empty(t, sub.Selected, "refresh transferred an ambiguous manual selection")
			assert.True(t, sub.SelectionRequired, "refresh transferred an ambiguous manual selection")
			for _, cn := range next.Connections {
				assert.False(t, cn.Disabled, "refresh transferred ambiguous disabled state to %q", cn.Name)
			}
		})
	}
}

// membersByLink keys feed members by their stable profile link so assertions
// never depend on feed order or generated IDs, and rejects duplicate links.
func membersByLink(t *testing.T, cfg *model.Config) map[string]model.Connection {
	t.Helper()
	out := make(map[string]model.Connection, len(cfg.Connections))
	for _, cn := range cfg.Connections {
		if cn.Subscription != "feed" {
			continue
		}
		_, duplicate := out[cn.Link]
		require.False(t, duplicate, "duplicate feed member for %q", cn.Link)
		out[cn.Link] = cn
	}
	return out
}

func TestStageRefreshedConfigManualInitialSelection(t *testing.T) {
	const linkA = "vless://11111111-2222-3333-4444-555555555555@a.example:443?security=tls#A"
	cfg := &model.Config{
		Subscriptions: []model.Subscription{{ID: "feed", Name: "Feed", URL: "https://provider.example/sub", Mode: model.SubscriptionAuto}},
		Connections: []model.Connection{
			{ID: "plain", Name: "Plain", Type: model.ConnLink, Link: "trojan://pw@plain.example:443#Plain"},
		},
	}
	cfg.Defaults()
	cfg.Subscriptions[0].Mode = model.SubscriptionManual
	servers, err := subscription.Parse([]byte(linkA + "\n" + bLink + "\n"))
	require.NoError(t, err)
	reversed, err := subscription.Parse([]byte(bLink + "\n" + linkA + "\n"))
	require.NoError(t, err)
	next, changed := Refresh(cfg, "feed", servers)
	require.True(t, changed, "first materialization must report a change")
	require.NoError(t, next.Validate(), "materialized manual config invalid")
	assertSelected := func(cfg *model.Config, want string) {
		t.Helper()
		selected := cfg.SubscriptionByID("feed").Selected
		require.NotEmpty(t, selected, "manual selection is empty, want first provider endpoint %q", want)
		require.Equal(t, membersByLink(t, cfg)[want].ID, selected, "manual selection mismatch for %q", want)
	}
	assertSelected(next, linkA)
	again, changed := Refresh(next, "feed", reversed)
	require.False(t, changed, "reordering the feed changed the existing manual selection or order")
	assertSelected(again, linkA)

	// Reuse fixed IDs for both orderings so one assertion always catches an
	// implementation that selects by opaque ID rather than provider order.
	next.SubscriptionByID("feed").Selected = ""
	for _, order := range [][]subscription.Server{servers, reversed} {
		materialized, _ := Refresh(next, "feed", order)
		assertSelected(materialized, order[0].Link)
	}
}
