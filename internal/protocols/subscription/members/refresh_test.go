package members

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const bLink = "trojan://pw@b.example:443#B"

func hasOpaqueMemberID(id string) bool {
	suffix, ok := strings.CutPrefix(id, "feed-m-")
	return ok && suffix != ""
}

func TestStageRefreshedConfigRegressionOrderAndOwnership(t *testing.T) {
	const primary = "feed-m-primary"
	const firstBackup = "feed-m-z"
	const secondBackup = "feed-m-a"
	const primaryLink = "trojan://sample@primary.example:443#Provider"
	const backupLink = "trojan://sample@backup.example:443#Other"
	raw := func() map[string]any {
		return map[string]any{
			"type": "socks", "server": "raw.example", "server_port": 1080,
			"tls": map[string]any{"enabled": true, "server_name": "raw.example"},
		}
	}
	unrelated := model.Connection{
		ID: "other-m-keep", Name: "Other feed", Type: model.ConnSingBox, Subscription: "other", Outbound: raw(),
	}
	makeConfig := func() *model.Config {
		other := unrelated
		other.Outbound = raw()
		return &model.Config{
			Revision: "live-revision",
			Subscriptions: []model.Subscription{
				{ID: "other", Selected: other.ID, ManualBackups: []string{"other-m-backup"}},
				{ID: "feed", Mode: model.SubscriptionManual, Selected: primary, ManualBackups: []string{firstBackup, "missing", secondBackup}},
			},
			Connections: []model.Connection{
				other,
				{ID: firstBackup, Name: "First backup", Subscription: "feed", Type: model.ConnLink, Link: backupLink, Disabled: true},
				{ID: "standalone", Name: "Standalone", Type: model.ConnLink, Link: "trojan://sample@standalone.example:443"},
				{ID: secondBackup, Name: "Second backup", Subscription: "feed", Type: model.ConnSingBox, Outbound: raw()},
				{ID: primary, Name: "Primary", Subscription: "feed", Type: model.ConnLink, Link: primaryLink},
			},
		}
	}
	cfg := makeConfig()
	provided := raw()
	next, changed := Refresh(cfg, "feed", []subscription.Server{
		{Link: backupLink}, {Link: primaryLink, Name: "Explicit"}, {Outbound: provided},
	})
	require.True(t, changed, "regrouped and renamed members must report a change")
	want := []model.Connection{
		unrelated,
		{ID: secondBackup, Name: "raw.example", Subscription: "feed", Type: model.ConnSingBox, Outbound: raw()},
		{ID: primary, Name: "Explicit", Subscription: "feed", Type: model.ConnLink, Link: primaryLink},
		{ID: firstBackup, Name: "backup.example", Subscription: "feed", Type: model.ConnLink, Link: backupLink, Disabled: true},
		{ID: "standalone", Name: "Standalone", Type: model.ConnLink, Link: "trojan://sample@standalone.example:443"},
	}
	require.Equal(t, want, next.Connections)
	wantSub := model.Subscription{ID: "feed", Mode: model.SubscriptionManual, Selected: primary, ManualBackups: []string{firstBackup, secondBackup}}
	require.Equal(t, wantSub, next.Subscriptions[1])
	require.Empty(t, next.Revision, "clone revision changed")
	require.Equal(t, model.Subscription{
		ID: "other", Selected: "other-m-keep", ManualBackups: []string{"other-m-backup"},
	}, next.Subscriptions[0], "unrelated subscription changed")

	next.Connections[0].Outbound["tls"].(map[string]any)["enabled"] = false
	next.Subscriptions[0].ManualBackups[0] = "edited"
	next.Subscriptions[1].ManualBackups[0] = "edited"
	next.Connections[1].Outbound["server_port"] = 8443
	provided["tls"].(map[string]any)["server_name"] = "modified.example"
	assert.Equal(t, 8443, provided["server_port"], "staged provider outbound no longer shares its top-level map")
	assert.Equal(t, "modified.example", next.Connections[1].Outbound["tls"].(map[string]any)["server_name"], "staged provider outbound no longer sees nested provider edits")
	require.Equal(t, makeConfig(), cfg, "staging or editing the result mutated the applied config")
}

func TestStageRefreshedConfigRegressionNameAndNoOp(t *testing.T) {
	const id = "feed-m-existing"
	for _, tt := range []struct {
		name        string
		oldLink     string
		currentLink string
		wantName    string
	}{
		{"parse failure uses ID", "not a connection link", "not a connection link", id},
		{"fragment does not count as a change", "trojan://sample@edge.example:443#Old", "trojan://sample@edge.example:443#New", "edge.example"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &model.Config{
				Subscriptions: []model.Subscription{{ID: "feed", ManualBackups: []string{}}},
				Connections:   []model.Connection{{ID: id, Name: tt.wantName, Subscription: "feed", Type: model.ConnLink, Link: tt.oldLink}},
			}
			next, changed := Refresh(cfg, "feed", []subscription.Server{{Link: tt.currentLink}})
			require.False(t, changed, "valid no-op result must be a distinct snapshot")
			require.NotSame(t, cfg, next, "valid no-op result must be a distinct snapshot")
			want := model.Connection{ID: id, Name: tt.wantName, Subscription: "feed", Type: model.ConnLink, Link: tt.currentLink}
			require.Equal(t, []model.Connection{want}, next.Connections)
			assert.Nil(t, next.Subscriptions[0].ManualBackups, "staging must normalize an empty backup list to nil without editing the input")
			assert.NotNil(t, cfg.Subscriptions[0].ManualBackups, "staging must normalize an empty backup list to nil without editing the input")
		})
	}
	t.Run("no server uses ID", func(t *testing.T) {
		cfg := &model.Config{Subscriptions: []model.Subscription{{ID: "feed", Mode: model.SubscriptionAuto}}}
		next, changed := Refresh(cfg, "feed", []subscription.Server{{Outbound: map[string]any{"type": "direct"}}})
		require.True(t, changed, "outbound without server was not staged")
		require.Len(t, next.Connections, 1, "outbound without server was not staged")
		got := next.Connections[0]
		require.True(t, hasOpaqueMemberID(got.ID), "member ID %q has no opaque suffix", got.ID)
		want := model.Connection{ID: got.ID, Name: got.ID, Type: model.ConnSingBox, Subscription: "feed", Outbound: map[string]any{"type": "direct"}}
		require.Equal(t, want, got)
		sub := next.Subscriptions[0]
		assert.Empty(t, sub.Selected, "auto refresh changed the manual pin")
		assert.False(t, sub.SelectionRequired, "auto refresh changed the manual pin")
	})
}

func TestStageRefreshedConfigRegressionEmptyAndInvalidInputs(t *testing.T) {
	for _, servers := range [][]subscription.Server{nil, {}} {
		t.Run(fmt.Sprintf("nil-feed=%v", servers == nil), func(t *testing.T) {
			empty := &model.Config{Subscriptions: []model.Subscription{{ID: "feed", Mode: model.SubscriptionManual}}}
			next, changed := Refresh(empty, "feed", servers)
			require.False(t, changed)
			require.NotNil(t, next.Connections)
			require.Empty(t, next.Connections)
			require.Equal(t, empty.Subscriptions, next.Subscriptions)

			empty.Connections = []model.Connection{{ID: "feed-m-current", Subscription: "feed", Type: model.ConnLink, Link: bLink}}
			empty.Subscriptions[0].Selected = "feed-m-current"
			empty.Subscriptions[0].ManualBackups = []string{"feed-m-gone"}
			next, changed = Refresh(empty, "feed", servers)
			want := model.Subscription{ID: "feed", Mode: model.SubscriptionManual, SelectionRequired: true}
			require.True(t, changed)
			require.NotNil(t, next.Connections)
			require.Empty(t, next.Connections)
			require.Equal(t, want, next.Subscriptions[0])
		})
	}
	for _, tt := range []struct {
		name string
		cfg  *model.Config
	}{{"nil config", nil}, {"missing subscription", &model.Config{Subscriptions: []model.Subscription{{ID: "other"}}}}} {
		t.Run(tt.name, func(t *testing.T) {
			require.Panics(t, func() {
				Refresh(tt.cfg, "feed", nil)
			}, "invalid staging context did not panic")
		})
	}
}

func TestStageRefreshedConfigRegressionAmbiguousExactProfile(t *testing.T) {
	const first = "feed-m-one"
	const second = "feed-m-two"
	cfg := &model.Config{
		Subscriptions: []model.Subscription{{ID: "feed", Mode: model.SubscriptionManual, Selected: first, ManualBackups: []string{second}}},
		Connections: []model.Connection{
			{ID: first, Subscription: "feed", Type: model.ConnLink, Link: bLink, Disabled: true},
			{ID: second, Subscription: "feed", Type: model.ConnLink, Link: bLink, Disabled: true},
		},
	}
	next, changed := Refresh(cfg, "feed", []subscription.Server{{Link: bLink}})
	require.True(t, changed, "duplicated persisted members not replaced")
	require.Len(t, next.Connections, 1, "duplicated persisted members not replaced")
	cn := next.Connections[0]
	require.True(t, hasOpaqueMemberID(cn.ID), "materialized member ID %q is not opaque", cn.ID)
	assert.NotEqual(t, first, cn.ID)
	assert.NotEqual(t, second, cn.ID)
	assert.False(t, cn.Disabled)
	assert.Equal(t, bLink, cn.Link)
	assert.Equal(t, "b.example", cn.Name)
	sub := next.Subscriptions[0]
	assert.Empty(t, sub.Selected, "ambiguous refresh silently kept or selected a route")
	assert.True(t, sub.SelectionRequired, "ambiguous refresh silently kept or selected a route")
	assert.Nil(t, sub.ManualBackups, "ambiguous refresh silently kept or selected a route")
}

func TestStageRefreshedConfigRegressionRawRotationBoundary(t *testing.T) {
	const oldID = "feed-m-current"
	for _, tt := range []struct {
		name    string
		change  func(old, next map[string]any)
		carry   bool
		display string
	}{
		{"ports range and nested credentials", func(_, _ map[string]any) {}, true, "edge.example"},
		{"different obfs type", func(_, next map[string]any) {
			next["obfs"].(map[string]any)["type"] = "different"
		}, false, "edge.example"},
		{"obfs without credentials", func(old, next map[string]any) {
			delete(old["obfs"].(map[string]any), "password")
			delete(next["obfs"].(map[string]any), "password")
		}, true, "edge.example"},
		{"no host", func(old, next map[string]any) {
			delete(old, "server")
			delete(next, "server")
		}, false, ""},
		{"no ports", func(old, next map[string]any) {
			delete(old, "server_ports")
			delete(next, "server_ports")
		}, false, "edge.example"},
		{"unencodable outbound", func(_, next map[string]any) {
			next["unsupported"] = func() {}
		}, false, "edge.example"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			raw := func(password string) map[string]any {
				return map[string]any{
					"type": "hysteria2", "server": "edge.example", "server_ports": []string{"443:444"},
					"password": password, "obfs": map[string]any{"type": "salamander", "password": password},
				}
			}
			old, provided := raw("old"), raw("new")
			tt.change(old, provided)
			cfg := &model.Config{
				Subscriptions: []model.Subscription{{ID: "feed", Mode: model.SubscriptionManual, Selected: oldID}},
				Connections:   []model.Connection{{ID: oldID, Subscription: "feed", Type: model.ConnSingBox, Outbound: old, Disabled: true}},
			}
			next, changed := Refresh(cfg, "feed", []subscription.Server{{Outbound: provided}})
			require.True(t, changed, "changed raw profile not staged")
			require.Len(t, next.Connections, 1, "changed raw profile not staged")
			cn := next.Connections[0]
			require.True(t, hasOpaqueMemberID(cn.ID), "member ID %q is not opaque", cn.ID)
			require.NotEqual(t, oldID, cn.ID, "member ID %q did not replace %q", cn.ID, oldID)
			name := tt.display
			if name == "" {
				name = cn.ID
			}
			assert.Equal(t, name, cn.Name)
			assert.Equal(t, tt.carry, cn.Disabled)
			assert.Equal(t, "new", cn.Outbound["password"])
			if tt.name != "obfs without credentials" {
				assert.Equal(t, "new", provided["obfs"].(map[string]any)["password"], "rotation matching mutated nested provider credentials")
			}
			selected := ""
			if tt.carry {
				selected = cn.ID
			}
			sub := next.Subscriptions[0]
			assert.Equal(t, selected, sub.Selected)
			assert.Equal(t, !tt.carry, sub.SelectionRequired)
		})
	}
}

func TestConnectionRotationKeyKeepsPortRangeIdentity(t *testing.T) {
	raw := func(label, ports string) model.Connection {
		return model.Connection{Type: model.ConnSingBox, Outbound: map[string]any{
			"type": "hysteria2", "server": "edge.invalid", "server_ports": []string{ports}, "tag": label,
		}}
	}
	old := connectionRotationKey(raw("old label", "443:445"))
	require.NotEmpty(t, old, "configured port range has no rotation identity")
	t.Run("label_only", func(t *testing.T) {
		assert.Equal(t, old, connectionRotationKey(raw("new label", "443:445")), "changing the display tag changed the rotation identity")
	})
	t.Run("changed_port_range", func(t *testing.T) {
		got := connectionRotationKey(raw("old label", "443:446"))
		assert.NotEmpty(t, got, "changing the port range did not produce a distinct rotation identity")
		assert.NotEqual(t, old, got, "changing the port range did not produce a distinct rotation identity")
	})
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
			require.Equal(t, tt.wantRemaps, remaps)
			assert.Equal(t, tt.fresh.ID, fresh[0].ID, "rotation changed the member ID")
			assert.True(t, fresh[0].Disabled, "rotation lost its disabled flag")
		})
	}
}
