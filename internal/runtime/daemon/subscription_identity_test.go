package daemon

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	submembers "github.com/ordo-systems/keen-proxy/internal/protocols/subscription/members"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Legacy builds persisted member IDs as subID-<16 hex digits of the unkeyed
// profile digest. These fixed values model a config written before opaque IDs.
const (
	legacyFeedIDOne  = "feed-0011223344556677"
	legacyFeedIDTwo  = "feed-8899aabbccddeeff"
	feedMemberPrefix = "feed-m-"

	// One host and TLS identity, two different client credentials. Rotating
	// either credential leaves the unkeyed rotation identity unchanged, so
	// intent can only be carried when the profile is unique on both sides.
	sharedEdgeLinkOne = "vless://11111111-2222-3333-4444-555555555555@edge.example:443?security=tls&sni=edge.example#Edge-One"
	sharedEdgeLinkTwo = "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@edge.example:443?security=tls&sni=edge.example#Edge-Two"
	sharedEdgeRotated = "vless://99999999-8888-7777-6666-555555555555@edge.example:443?security=tls&sni=edge.example#Edge-Rotated"
)

func legacyFeedMember(id, link string, disabled bool) model.Connection {
	return model.Connection{
		ID:           id,
		Name:         "legacy profile",
		Type:         model.ConnLink,
		Link:         link,
		Subscription: "feed",
		Disabled:     disabled,
	}
}

// legacyFeedConfig builds the persisted shape older builds wrote: fixed digest
// member IDs, a manual selected pin, and per-member disabled switches.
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

func requireOpaqueFeedMemberID(t *testing.T, id, oldID string) {
	t.Helper()
	require.True(t, strings.HasPrefix(id, feedMemberPrefix), "member ID %q is not an opaque %q ID", id, feedMemberPrefix)
	require.Greater(t, len(id), len(feedMemberPrefix), "member ID %q has no opaque suffix", id)
	require.NotEqual(t, oldID, id, "member ID %q was not replaced", id)
	if digest := strings.TrimPrefix(oldID, "feed-"); len(digest) == 16 && digest != oldID {
		require.NotContains(t, id, digest, "member ID %q embeds the legacy digest %q", id, digest)
	}
}

// membersByLink keys subscription members by their stable profile link. Feed
// order and generated IDs must never be used to find a logical server.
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

// A successful refresh must migrate legacy digest IDs to opaque ones while
// keeping the manual pin and disabled switches attached to the same profiles.
func TestSubscriptionIdentityLegacyMigrationPreservesSelectedAndDisabled(t *testing.T) {
	cfg := legacyFeedConfig(t, legacyFeedIDOne,
		legacyFeedMember(legacyFeedIDOne, linkA, false),
		legacyFeedMember(legacyFeedIDTwo, linkB, true),
	)

	next, changed := submembers.Refresh(cfg, "feed", parseServers(t, linkA, linkB))
	require.True(t, changed, "legacy digest IDs must be replaced on refresh")
	require.NoError(t, next.Validate(), "migrated configuration invalid")

	members := membersByLink(t, next)
	selected, disabled := members[linkA], members[linkB]
	requireOpaqueFeedMemberID(t, selected.ID, legacyFeedIDOne)
	requireOpaqueFeedMemberID(t, disabled.ID, legacyFeedIDTwo)
	require.NotEqual(t, selected.ID, disabled.ID, "two profiles share the opaque ID %q", selected.ID)
	assert.False(t, selected.Disabled, "enabled profile became disabled during migration")
	assert.True(t, disabled.Disabled, "disabled profile lost its disabled switch during migration")

	sub := next.SubscriptionByID("feed")
	require.Equal(t, model.SubscriptionManual, sub.Mode, "manual mode changed during migration: %+v", sub)
	require.False(t, sub.SelectionRequired, "manual mode changed during migration: %+v", sub)
	require.Equal(t, selected.ID, sub.Selected, "manual pin moved to %q, want the migrated profile %q", sub.Selected, selected.ID)
	for _, id := range next.SubscriptionMembers("feed") {
		require.NotEqual(t, legacyFeedIDOne, id, "legacy digest ID %q survived refresh", id)
		require.NotEqual(t, legacyFeedIDTwo, id, "legacy digest ID %q survived refresh", id)
	}
}

// The migrated selection and switches must survive a real save/parse cycle,
// and a repeated feed (in any order) must keep every opaque ID stable.
func TestSubscriptionIdentityLegacyMigrationSurvivesReloadAndRepeat(t *testing.T) {
	cfg := legacyFeedConfig(t, legacyFeedIDOne,
		legacyFeedMember(legacyFeedIDOne, linkA, false),
		legacyFeedMember(legacyFeedIDTwo, linkB, true),
	)
	migrated, _ := submembers.Refresh(cfg, "feed", parseServers(t, linkA, linkB))

	raw, err := migrated.Marshal()
	require.NoError(t, err)
	reloaded, err := model.Parse(raw)
	require.NoError(t, err, "migrated configuration does not reload")

	members := membersByLink(t, reloaded)
	sub := reloaded.SubscriptionByID("feed")
	require.Equal(t, model.SubscriptionManual, sub.Mode, "reload changed the manual selection contract: %+v", sub)
	require.False(t, sub.SelectionRequired, "reload changed the manual selection contract: %+v", sub)
	require.Equal(t, members[linkA].ID, sub.Selected, "reload lost migrated intent: sub=%+v members=%+v", sub, members)
	require.True(t, members[linkB].Disabled, "reload lost migrated intent: sub=%+v members=%+v", sub, members)
	require.False(t, members[linkA].Disabled, "reload lost migrated intent: sub=%+v members=%+v", sub, members)

	// Shuffled provider order after a restart must not churn IDs.
	repeated, changed := submembers.Refresh(reloaded, "feed", parseServers(t, linkB, linkA))
	require.False(t, changed, "repeat of the same feed after reload reported a change")
	repeatMembers := membersByLink(t, repeated)
	for link, want := range members {
		got := repeatMembers[link]
		require.Equal(t, want.ID, got.ID, "profile %q changed after reload: got %+v, want %+v", link, got, want)
		require.Equal(t, want.Disabled, got.Disabled, "profile %q changed after reload: got %+v, want %+v", link, got, want)
	}
	after := repeated.SubscriptionByID("feed")
	require.Equal(t, sub.Selected, after.Selected, "selected pin changed after reload: %q -> %q", sub.Selected, after.Selected)
}

// Two credentials for the same endpoint are distinct profiles. Legacy exact
// matches must keep both intent assignments when the provider shuffles order,
// and the opaque IDs must remain stable across repeats and reloads.
func TestSubscriptionIdentitySameEndpointCredentialsKeepIDsAcrossShuffle(t *testing.T) {
	cfg := legacyFeedConfig(t, legacyFeedIDOne,
		legacyFeedMember(legacyFeedIDOne, sharedEdgeLinkOne, false),
		legacyFeedMember(legacyFeedIDTwo, sharedEdgeLinkTwo, true),
	)

	next, changed := submembers.Refresh(cfg, "feed", parseServers(t, sharedEdgeLinkTwo, sharedEdgeLinkOne))
	require.True(t, changed, "legacy lists on a shared endpoint must still migrate")
	require.Len(t, next.SubscriptionMembers("feed"), 2, "shared endpoint profiles collapsed")

	members := membersByLink(t, next)
	first, second := members[sharedEdgeLinkOne], members[sharedEdgeLinkTwo]
	requireOpaqueFeedMemberID(t, first.ID, legacyFeedIDOne)
	requireOpaqueFeedMemberID(t, second.ID, legacyFeedIDTwo)
	require.NotEqual(t, first.ID, second.ID, "shared endpoint profiles collapsed to ID %q", first.ID)
	require.False(t, first.Disabled, "disabled switches followed provider order: %+v", members)
	require.True(t, second.Disabled, "disabled switches followed provider order: %+v", members)
	require.Equal(t, first.ID, next.SubscriptionByID("feed").Selected, "manual pin moved")

	for _, order := range [][]string{
		{sharedEdgeLinkOne, sharedEdgeLinkTwo},
		{sharedEdgeLinkTwo, sharedEdgeLinkOne},
	} {
		repeated, changed := submembers.Refresh(next, "feed", parseServers(t, order...))
		require.False(t, changed, "repeat order %v reported a change", order)
		for link, want := range members {
			got := membersByLink(t, repeated)[link]
			require.Equal(t, want.ID, got.ID, "profile %q churned on repeat: got %+v, want %+v", link, got, want)
			require.Equal(t, want.Disabled, got.Disabled, "profile %q churned on repeat: got %+v, want %+v", link, got, want)
		}
	}

	raw, err := next.Marshal()
	require.NoError(t, err)
	reloaded, err := model.Parse(raw)
	require.NoError(t, err, "shared endpoint configuration does not reload")
	afterReload, changed := submembers.Refresh(reloaded, "feed", parseServers(t, sharedEdgeLinkTwo, sharedEdgeLinkOne))
	require.False(t, changed, "shared endpoint IDs churned after reload")
	for link, want := range members {
		got := membersByLink(t, afterReload)[link]
		require.Equal(t, want.ID, got.ID, "profile %q churned after reload: got %+v, want %+v", link, got, want)
		require.Equal(t, want.Disabled, got.Disabled, "profile %q churned after reload: got %+v, want %+v", link, got, want)
	}
}

// A credential rotation on a unique profile keeps the operator's manual pin,
// but the persisted ID must change because it no longer identifies the same
// credentials (and must stay opaque).
func TestSubscriptionIdentityCredentialRotationCarriesUnambiguousManualChoice(t *testing.T) {
	cfg := legacyFeedConfig(t, legacyFeedIDOne, legacyFeedMember(legacyFeedIDOne, linkA, false))
	migrated, _ := submembers.Refresh(cfg, "feed", parseServers(t, linkA))
	before := membersByLink(t, migrated)[linkA]
	requireOpaqueFeedMemberID(t, before.ID, legacyFeedIDOne)

	rotated := "vless://99999999-8888-7777-6666-555555555555@a.example:443?security=tls#A-Rotated"
	next, changed := submembers.Refresh(migrated, "feed", parseServers(t, rotated))
	require.True(t, changed, "credential rotation must replace the persisted ID")
	after := membersByLink(t, next)[rotated]
	requireOpaqueFeedMemberID(t, after.ID, before.ID)
	require.NotEqual(t, before.ID, after.ID, "rotated credentials reused the previous member ID")
	assert.False(t, after.Disabled, "unique rotation disabled the selected profile")
	sub := next.SubscriptionByID("feed")
	require.Equal(t, model.SubscriptionManual, sub.Mode, "unique rotation changed manual mode: %+v", sub)
	require.False(t, sub.SelectionRequired, "unique rotation changed manual mode: %+v", sub)
	require.Equal(t, after.ID, sub.Selected, "manual pin was not carried to rotated ID")

	raw, err := next.Marshal()
	require.NoError(t, err)
	reloaded, err := model.Parse(raw)
	require.NoError(t, err, "rotated configuration does not reload")
	stable, changed := submembers.Refresh(reloaded, "feed", parseServers(t, rotated))
	require.False(t, changed, "rotated selection churned after reload: sub=%+v", stable.SubscriptionByID("feed"))
	require.Equal(t, after.ID, stable.SubscriptionByID("feed").Selected, "rotated selection churned after reload")
}

// When several profiles share a rotation identity, a credential change is
// ambiguous. The pin must be cleared with selection_required, and disabled
// intent must stay on the exact profile instead of leaking to the new one.
func TestSubscriptionIdentityAmbiguousRotationDropsManualChoice(t *testing.T) {
	cfg := legacyFeedConfig(t, legacyFeedIDOne,
		legacyFeedMember(legacyFeedIDOne, sharedEdgeLinkOne, false),
		legacyFeedMember(legacyFeedIDTwo, sharedEdgeLinkTwo, true),
	)

	next, changed := submembers.Refresh(cfg, "feed", parseServers(t, sharedEdgeRotated, sharedEdgeLinkTwo))
	require.True(t, changed, "ambiguous rotation must persist the new credential profile")
	members := membersByLink(t, next)
	rotated, exact := members[sharedEdgeRotated], members[sharedEdgeLinkTwo]
	requireOpaqueFeedMemberID(t, rotated.ID, legacyFeedIDOne)
	requireOpaqueFeedMemberID(t, exact.ID, legacyFeedIDTwo)
	assert.False(t, rotated.Disabled, "ambiguous rotation transferred disabled state to the new credentials")
	assert.True(t, exact.Disabled, "exact profile lost its disabled switch during ambiguous rotation")

	sub := next.SubscriptionByID("feed")
	require.Equal(t, model.SubscriptionManual, sub.Mode, "ambiguous rotation must require a new manual choice, got %+v", sub)
	require.Empty(t, sub.Selected, "ambiguous rotation must require a new manual choice, got %+v", sub)
	require.True(t, sub.SelectionRequired, "ambiguous rotation must require a new manual choice, got %+v", sub)

	raw, err := next.Marshal()
	require.NoError(t, err)
	reloaded, err := model.Parse(raw)
	require.NoError(t, err, "ambiguous rotation configuration does not reload")
	stable, changed := submembers.Refresh(reloaded, "feed", parseServers(t, sharedEdgeLinkTwo, sharedEdgeRotated))
	require.False(t, changed, "ambiguous rotation churned IDs after reload")
	stableSub := stable.SubscriptionByID("feed")
	require.Empty(t, stableSub.Selected, "reload released the required manual choice: %+v", stableSub)
	require.True(t, stableSub.SelectionRequired, "reload released the required manual choice: %+v", stableSub)
	stableMembers := membersByLink(t, stable)
	require.Equal(t, rotated.ID, stableMembers[sharedEdgeRotated].ID, "IDs or disabled intent churned after reload: %+v", stableMembers)
	require.True(t, stableMembers[sharedEdgeLinkTwo].Disabled, "IDs or disabled intent churned after reload: %+v", stableMembers)
}

// End to end: an old persisted config refreshes through the real fetch/apply
// path over a loopback provider, and the saved YAML reloads with opaque IDs
// and the same manual and disabled choices.
func TestSubscriptionRefreshLegacyModelMigratesOverLoopback(t *testing.T) {
	holdMemoryLimit(t)
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(linkA + "\n" + linkB + "\n"))
	}))
	t.Cleanup(feed.Close)

	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	cfg := quietConfig(t)
	cfg.Subscriptions = []model.Subscription{{
		ID:       "feed",
		Name:     "Provider",
		URL:      feed.URL,
		Mode:     model.SubscriptionManual,
		Selected: legacyFeedIDOne,
	}}
	cfg.Connections = []model.Connection{
		legacyFeedMember(legacyFeedIDOne, linkA, false),
		legacyFeedMember(legacyFeedIDTwo, linkB, true),
	}
	cfg.Defaults()
	require.NoError(t, cfg.Validate(), "legacy daemon fixture is invalid")

	d := newMemoryDaemon(t, path, &gateRunner{})
	t.Cleanup(d.shutdown)
	require.NoError(t, d.Apply(t.Context(), cfg), "apply legacy configuration")
	got := d.Config().SubscriptionMembers("feed")
	require.Len(t, got, 2, "legacy IDs were not installed: %v", got)
	require.Equal(t, legacyFeedIDOne, got[0], "legacy IDs were not installed: %v", got)

	require.NoError(t, d.RefreshSubscription(t.Context(), "feed"), "legacy refresh over loopback")
	applied := d.Config()
	members := membersByLink(t, applied)
	first, second := members[linkA], members[linkB]
	requireOpaqueFeedMemberID(t, first.ID, legacyFeedIDOne)
	requireOpaqueFeedMemberID(t, second.ID, legacyFeedIDTwo)
	require.False(t, first.Disabled, "refresh lost disabled switches: %+v", members)
	require.True(t, second.Disabled, "refresh lost disabled switches: %+v", members)
	sub := applied.SubscriptionByID("feed")
	require.Equal(t, first.ID, sub.Selected, "refresh lost the manual choice: %+v", sub)
	require.False(t, sub.SelectionRequired, "refresh lost the manual choice: %+v", sub)
	require.Equal(t, first.ID, selectorNow(t, d, compile.SubscriptionTagPrefix+"feed"), "live selector want migrated manual choice")

	saved, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NotContains(t, string(saved), legacyFeedIDOne, "saved configuration still contains legacy digest IDs")
	require.NotContains(t, string(saved), legacyFeedIDTwo, "saved configuration still contains legacy digest IDs")
	require.Contains(t, string(saved), feedMemberPrefix, "saved configuration has no %q member ID", feedMemberPrefix)

	// configstore.Load is exactly the daemon startup path for managed files.
	reloaded, err := configstore.Load(path)
	require.NoError(t, err, "saved migrated configuration does not reload")
	reloadedMembers := membersByLink(t, reloaded)
	require.Equal(t, reloadedMembers[linkA].ID, reloaded.SubscriptionByID("feed").Selected, "reload after refresh lost intent: sub=%+v members=%+v", reloaded.SubscriptionByID("feed"), reloadedMembers)
	require.True(t, reloadedMembers[linkB].Disabled, "reload after refresh lost intent: sub=%+v members=%+v", reloaded.SubscriptionByID("feed"), reloadedMembers)
	require.False(t, reloadedMembers[linkA].Disabled, "reload after refresh lost intent: sub=%+v members=%+v", reloaded.SubscriptionByID("feed"), reloadedMembers)
	repeated, changed := submembers.Refresh(reloaded, "feed", parseServers(t, linkB, linkA))
	require.False(t, changed, "reloaded daemon would restart the engine on the next identical feed")
	for link, want := range reloadedMembers {
		require.Equal(t, want.ID, membersByLink(t, repeated)[link].ID, "profile %q lost its opaque ID across reload", link)
	}
}
