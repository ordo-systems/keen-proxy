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
	if err := cfg.Validate(); err != nil {
		t.Fatalf("legacy fixture is not a valid model: %v", err)
	}
	return cfg
}

func requireOpaqueFeedMemberID(t *testing.T, id, oldID string) {
	t.Helper()
	if !strings.HasPrefix(id, feedMemberPrefix) {
		t.Fatalf("member ID %q is not an opaque %q ID", id, feedMemberPrefix)
	}
	if len(id) == len(feedMemberPrefix) {
		t.Fatalf("member ID %q has no opaque suffix", id)
	}
	if id == oldID {
		t.Fatalf("member ID %q was not replaced", id)
	}
	if digest := strings.TrimPrefix(oldID, "feed-"); len(digest) == 16 && digest != oldID && strings.Contains(id, digest) {
		t.Fatalf("member ID %q embeds the legacy digest %q", id, digest)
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
		if _, duplicate := out[cn.Link]; duplicate {
			t.Fatalf("duplicate feed member for %q", cn.Link)
		}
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
	if !changed {
		t.Fatal("legacy digest IDs must be replaced on refresh")
	}
	if err := next.Validate(); err != nil {
		t.Fatalf("migrated configuration invalid: %v", err)
	}

	members := membersByLink(t, next)
	selected, disabled := members[linkA], members[linkB]
	requireOpaqueFeedMemberID(t, selected.ID, legacyFeedIDOne)
	requireOpaqueFeedMemberID(t, disabled.ID, legacyFeedIDTwo)
	if selected.ID == disabled.ID {
		t.Fatalf("two profiles share the opaque ID %q", selected.ID)
	}
	if selected.Disabled {
		t.Error("enabled profile became disabled during migration")
	}
	if !disabled.Disabled {
		t.Error("disabled profile lost its disabled switch during migration")
	}

	sub := next.SubscriptionByID("feed")
	if sub.Mode != model.SubscriptionManual || sub.SelectionRequired {
		t.Fatalf("manual mode changed during migration: %+v", sub)
	}
	if sub.Selected != selected.ID {
		t.Fatalf("manual pin moved to %q, want the migrated profile %q", sub.Selected, selected.ID)
	}
	for _, id := range next.SubscriptionMembers("feed") {
		if id == legacyFeedIDOne || id == legacyFeedIDTwo {
			t.Fatalf("legacy digest ID %q survived refresh", id)
		}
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
	if err != nil {
		t.Fatal(err)
	}
	reloaded, err := model.Parse(raw)
	if err != nil {
		t.Fatalf("migrated configuration does not reload: %v", err)
	}

	members := membersByLink(t, reloaded)
	sub := reloaded.SubscriptionByID("feed")
	if sub.Mode != model.SubscriptionManual || sub.SelectionRequired {
		t.Fatalf("reload changed the manual selection contract: %+v", sub)
	}
	if sub.Selected != members[linkA].ID || !members[linkB].Disabled || members[linkA].Disabled {
		t.Fatalf("reload lost migrated intent: sub=%+v members=%+v", sub, members)
	}

	// Shuffled provider order after a restart must not churn IDs.
	repeated, changed := submembers.Refresh(reloaded, "feed", parseServers(t, linkB, linkA))
	if changed {
		t.Fatal("repeat of the same feed after reload reported a change")
	}
	repeatMembers := membersByLink(t, repeated)
	for link, want := range members {
		got := repeatMembers[link]
		if got.ID != want.ID || got.Disabled != want.Disabled {
			t.Fatalf("profile %q changed after reload: got %+v, want %+v", link, got, want)
		}
	}
	if after := repeated.SubscriptionByID("feed"); after.Selected != sub.Selected {
		t.Fatalf("selected pin changed after reload: %q -> %q", sub.Selected, after.Selected)
	}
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
	if !changed {
		t.Fatal("legacy lists on a shared endpoint must still migrate")
	}
	if got := len(next.SubscriptionMembers("feed")); got != 2 {
		t.Fatalf("shared endpoint profiles collapsed into %d member(s)", got)
	}

	members := membersByLink(t, next)
	first, second := members[sharedEdgeLinkOne], members[sharedEdgeLinkTwo]
	requireOpaqueFeedMemberID(t, first.ID, legacyFeedIDOne)
	requireOpaqueFeedMemberID(t, second.ID, legacyFeedIDTwo)
	if first.ID == second.ID {
		t.Fatalf("shared endpoint profiles collapsed to ID %q", first.ID)
	}
	if first.Disabled || !second.Disabled {
		t.Fatalf("disabled switches followed provider order: %+v", members)
	}
	if selected := next.SubscriptionByID("feed").Selected; selected != first.ID {
		t.Fatalf("manual pin moved to %q, want %q", selected, first.ID)
	}

	for _, order := range [][]string{
		{sharedEdgeLinkOne, sharedEdgeLinkTwo},
		{sharedEdgeLinkTwo, sharedEdgeLinkOne},
	} {
		repeated, changed := submembers.Refresh(next, "feed", parseServers(t, order...))
		if changed {
			t.Fatalf("repeat order %v reported a change", order)
		}
		for link, want := range members {
			if got := membersByLink(t, repeated)[link]; got.ID != want.ID || got.Disabled != want.Disabled {
				t.Fatalf("profile %q churned on repeat: got %+v, want %+v", link, got, want)
			}
		}
	}

	raw, err := next.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	reloaded, err := model.Parse(raw)
	if err != nil {
		t.Fatalf("shared endpoint configuration does not reload: %v", err)
	}
	afterReload, changed := submembers.Refresh(reloaded, "feed", parseServers(t, sharedEdgeLinkTwo, sharedEdgeLinkOne))
	if changed {
		t.Fatal("shared endpoint IDs churned after reload")
	}
	for link, want := range members {
		if got := membersByLink(t, afterReload)[link]; got.ID != want.ID || got.Disabled != want.Disabled {
			t.Fatalf("profile %q churned after reload: got %+v, want %+v", link, got, want)
		}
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
	if !changed {
		t.Fatal("credential rotation must replace the persisted ID")
	}
	after := membersByLink(t, next)[rotated]
	requireOpaqueFeedMemberID(t, after.ID, before.ID)
	if after.ID == before.ID {
		t.Fatal("rotated credentials reused the previous member ID")
	}
	if after.Disabled {
		t.Error("unique rotation disabled the selected profile")
	}
	sub := next.SubscriptionByID("feed")
	if sub.Mode != model.SubscriptionManual || sub.SelectionRequired {
		t.Fatalf("unique rotation changed manual mode: %+v", sub)
	}
	if sub.Selected != after.ID {
		t.Fatalf("manual pin was not carried to rotated ID: selected %q, want %q", sub.Selected, after.ID)
	}

	raw, err := next.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	reloaded, err := model.Parse(raw)
	if err != nil {
		t.Fatalf("rotated configuration does not reload: %v", err)
	}
	stable, changed := submembers.Refresh(reloaded, "feed", parseServers(t, rotated))
	if changed || stable.SubscriptionByID("feed").Selected != after.ID {
		t.Fatalf("rotated selection churned after reload: changed=%v sub=%+v", changed, stable.SubscriptionByID("feed"))
	}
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
	if !changed {
		t.Fatal("ambiguous rotation must persist the new credential profile")
	}
	members := membersByLink(t, next)
	rotated, exact := members[sharedEdgeRotated], members[sharedEdgeLinkTwo]
	requireOpaqueFeedMemberID(t, rotated.ID, legacyFeedIDOne)
	requireOpaqueFeedMemberID(t, exact.ID, legacyFeedIDTwo)
	if rotated.Disabled {
		t.Error("ambiguous rotation transferred disabled state to the new credentials")
	}
	if !exact.Disabled {
		t.Error("exact profile lost its disabled switch during ambiguous rotation")
	}

	sub := next.SubscriptionByID("feed")
	if sub.Mode != model.SubscriptionManual || sub.Selected != "" || !sub.SelectionRequired {
		t.Fatalf("ambiguous rotation must require a new manual choice, got %+v", sub)
	}

	raw, err := next.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	reloaded, err := model.Parse(raw)
	if err != nil {
		t.Fatalf("ambiguous rotation configuration does not reload: %v", err)
	}
	stable, changed := submembers.Refresh(reloaded, "feed", parseServers(t, sharedEdgeLinkTwo, sharedEdgeRotated))
	if changed {
		t.Fatal("ambiguous rotation churned IDs after reload")
	}
	stableSub := stable.SubscriptionByID("feed")
	if stableSub.Selected != "" || !stableSub.SelectionRequired {
		t.Fatalf("reload released the required manual choice: %+v", stableSub)
	}
	stableMembers := membersByLink(t, stable)
	if stableMembers[sharedEdgeRotated].ID != rotated.ID || !stableMembers[sharedEdgeLinkTwo].Disabled {
		t.Fatalf("IDs or disabled intent churned after reload: %+v", stableMembers)
	}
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
	if err := cfg.Validate(); err != nil {
		t.Fatalf("legacy daemon fixture is invalid: %v", err)
	}

	d := newMemoryDaemon(t, path, &gateRunner{})
	t.Cleanup(d.shutdown)
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatalf("apply legacy configuration: %v", err)
	}
	if got := d.Config().SubscriptionMembers("feed"); len(got) != 2 || got[0] != legacyFeedIDOne {
		t.Fatalf("legacy IDs were not installed: %v", got)
	}

	if err := d.RefreshSubscription(t.Context(), "feed"); err != nil {
		t.Fatalf("legacy refresh over loopback: %v", err)
	}
	applied := d.Config()
	members := membersByLink(t, applied)
	first, second := members[linkA], members[linkB]
	requireOpaqueFeedMemberID(t, first.ID, legacyFeedIDOne)
	requireOpaqueFeedMemberID(t, second.ID, legacyFeedIDTwo)
	if first.Disabled || !second.Disabled {
		t.Fatalf("refresh lost disabled switches: %+v", members)
	}
	sub := applied.SubscriptionByID("feed")
	if sub.Selected != first.ID || sub.SelectionRequired {
		t.Fatalf("refresh lost the manual choice: %+v", sub)
	}
	if got := selectorNow(t, d, compile.SubscriptionTagPrefix+"feed"); got != first.ID {
		t.Fatalf("live selector = %q, want migrated manual choice %q", got, first.ID)
	}

	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(saved), legacyFeedIDOne) || strings.Contains(string(saved), legacyFeedIDTwo) {
		t.Fatal("saved configuration still contains legacy digest IDs")
	}
	if !strings.Contains(string(saved), feedMemberPrefix) {
		t.Fatalf("saved configuration has no %q member ID", feedMemberPrefix)
	}

	// configstore.Load is exactly the daemon startup path for managed files.
	reloaded, err := configstore.Load(path)
	if err != nil {
		t.Fatalf("saved migrated configuration does not reload: %v", err)
	}
	reloadedMembers := membersByLink(t, reloaded)
	if reloaded.SubscriptionByID("feed").Selected != reloadedMembers[linkA].ID ||
		!reloadedMembers[linkB].Disabled || reloadedMembers[linkA].Disabled {
		t.Fatalf("reload after refresh lost intent: sub=%+v members=%+v", reloaded.SubscriptionByID("feed"), reloadedMembers)
	}
	repeated, changed := submembers.Refresh(reloaded, "feed", parseServers(t, linkB, linkA))
	if changed {
		t.Fatal("reloaded daemon would restart the engine on the next identical feed")
	}
	for link, want := range reloadedMembers {
		if got := membersByLink(t, repeated)[link]; got.ID != want.ID {
			t.Fatalf("profile %q lost its opaque ID across reload", link)
		}
	}
}
