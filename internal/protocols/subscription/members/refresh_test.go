package members

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription"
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
	if !changed {
		t.Fatal("regrouped and renamed members must report a change")
	}
	want := []model.Connection{
		unrelated,
		{ID: secondBackup, Name: "raw.example", Subscription: "feed", Type: model.ConnSingBox, Outbound: raw()},
		{ID: primary, Name: "Explicit", Subscription: "feed", Type: model.ConnLink, Link: primaryLink},
		{ID: firstBackup, Name: "backup.example", Subscription: "feed", Type: model.ConnLink, Link: backupLink, Disabled: true},
		{ID: "standalone", Name: "Standalone", Type: model.ConnLink, Link: "trojan://sample@standalone.example:443"},
	}
	if !reflect.DeepEqual(next.Connections, want) {
		t.Fatalf("connections = %#v, want %#v", next.Connections, want)
	}
	wantSub := model.Subscription{ID: "feed", Mode: model.SubscriptionManual, Selected: primary, ManualBackups: []string{firstBackup, secondBackup}}
	if got := next.Subscriptions[1]; !reflect.DeepEqual(got, wantSub) {
		t.Fatalf("staged subscription = %+v, want %+v", got, wantSub)
	}
	if next.Revision != "" || !reflect.DeepEqual(next.Subscriptions[0], model.Subscription{
		ID: "other", Selected: "other-m-keep", ManualBackups: []string{"other-m-backup"},
	}) {
		t.Fatalf("clone revision or unrelated subscription changed: revision=%q subscriptions=%+v", next.Revision, next.Subscriptions)
	}

	next.Connections[0].Outbound["tls"].(map[string]any)["enabled"] = false
	next.Subscriptions[0].ManualBackups[0] = "edited"
	next.Subscriptions[1].ManualBackups[0] = "edited"
	next.Connections[1].Outbound["server_port"] = 8443
	provided["tls"].(map[string]any)["server_name"] = "modified.example"
	if got := provided["server_port"]; got != 8443 {
		t.Errorf("staged provider outbound no longer shares its top-level map, port = %v", got)
	}
	if got := next.Connections[1].Outbound["tls"].(map[string]any)["server_name"]; got != "modified.example" {
		t.Errorf("staged provider outbound no longer sees nested provider edits, name = %v", got)
	}
	if !reflect.DeepEqual(cfg, makeConfig()) {
		t.Fatal("staging or editing the result mutated the applied config")
	}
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
			if changed || next == cfg {
				t.Fatalf("valid no-op result must be a distinct snapshot: changed=%v", changed)
			}
			want := model.Connection{ID: id, Name: tt.wantName, Subscription: "feed", Type: model.ConnLink, Link: tt.currentLink}
			if len(next.Connections) != 1 || !reflect.DeepEqual(next.Connections[0], want) {
				t.Fatalf("staged connections = %#v, want [%#v]", next.Connections, want)
			}
			if next.Subscriptions[0].ManualBackups != nil || cfg.Subscriptions[0].ManualBackups == nil {
				t.Fatal("staging must normalize an empty backup list to nil without editing the input")
			}
		})
	}
	t.Run("no server uses ID", func(t *testing.T) {
		cfg := &model.Config{Subscriptions: []model.Subscription{{ID: "feed", Mode: model.SubscriptionAuto}}}
		next, changed := Refresh(cfg, "feed", []subscription.Server{{Outbound: map[string]any{"type": "direct"}}})
		if !changed || len(next.Connections) != 1 {
			t.Fatalf("outbound without server was not staged: changed=%v connections=%+v", changed, next.Connections)
		}
		got := next.Connections[0]
		if !hasOpaqueMemberID(got.ID) {
			t.Fatalf("member ID %q has no opaque suffix", got.ID)
		}
		want := model.Connection{ID: got.ID, Name: got.ID, Type: model.ConnSingBox, Subscription: "feed", Outbound: map[string]any{"type": "direct"}}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("member without server = %+v, want %+v", got, want)
		}
		if got := next.Subscriptions[0]; got.Selected != "" || got.SelectionRequired {
			t.Fatalf("auto refresh changed the manual pin: %+v", got)
		}
	})
}

func TestStageRefreshedConfigRegressionEmptyAndInvalidInputs(t *testing.T) {
	for _, servers := range [][]subscription.Server{nil, {}} {
		t.Run(fmt.Sprintf("nil-feed=%v", servers == nil), func(t *testing.T) {
			empty := &model.Config{Subscriptions: []model.Subscription{{ID: "feed", Mode: model.SubscriptionManual}}}
			next, changed := Refresh(empty, "feed", servers)
			if changed || next.Connections == nil || len(next.Connections) != 0 || !reflect.DeepEqual(next.Subscriptions, empty.Subscriptions) {
				t.Fatalf("empty stage: changed=%v connections=%#v subscriptions=%+v", changed, next.Connections, next.Subscriptions)
			}

			empty.Connections = []model.Connection{{ID: "feed-m-current", Subscription: "feed", Type: model.ConnLink, Link: bLink}}
			empty.Subscriptions[0].Selected = "feed-m-current"
			empty.Subscriptions[0].ManualBackups = []string{"feed-m-gone"}
			next, changed = Refresh(empty, "feed", servers)
			want := model.Subscription{ID: "feed", Mode: model.SubscriptionManual, SelectionRequired: true}
			if !changed || next.Connections == nil || len(next.Connections) != 0 || !reflect.DeepEqual(next.Subscriptions[0], want) {
				t.Fatalf("withdrawn feed: changed=%v connections=%#v subscription=%+v, want %+v", changed, next.Connections, next.Subscriptions[0], want)
			}
		})
	}
	for _, tt := range []struct {
		name string
		cfg  *model.Config
	}{{"nil config", nil}, {"missing subscription", &model.Config{Subscriptions: []model.Subscription{{ID: "other"}}}}} {
		t.Run(tt.name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatal("invalid staging context did not panic")
				}
			}()
			Refresh(tt.cfg, "feed", nil)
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
	if !changed || len(next.Connections) != 1 {
		t.Fatalf("duplicated persisted members not replaced: changed=%v connections=%+v", changed, next.Connections)
	}
	cn := next.Connections[0]
	if !hasOpaqueMemberID(cn.ID) || cn.ID == first || cn.ID == second || cn.Disabled || cn.Link != bLink || cn.Name != "b.example" {
		t.Fatalf("materialized member inherited ambiguous intent or the wrong profile: %+v", cn)
	}
	if got := next.Subscriptions[0]; got.Selected != "" || !got.SelectionRequired || got.ManualBackups != nil {
		t.Fatalf("ambiguous refresh silently kept or selected a route: %+v", got)
	}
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
			if !changed || len(next.Connections) != 1 {
				t.Fatalf("changed raw profile not staged: changed=%v connections=%+v", changed, next.Connections)
			}
			cn := next.Connections[0]
			if !hasOpaqueMemberID(cn.ID) || cn.ID == oldID {
				t.Fatalf("member ID %q did not replace %q with a new opaque ID", cn.ID, oldID)
			}
			name := tt.display
			if name == "" {
				name = cn.ID
			}
			if cn.Name != name || cn.Disabled != tt.carry || cn.Outbound["password"] != "new" {
				t.Fatalf("staged member = %+v, want name %q, disabled %v and new credentials", cn, name, tt.carry)
			}
			if tt.name != "obfs without credentials" {
				if got := provided["obfs"].(map[string]any)["password"]; got != "new" {
					t.Fatalf("rotation matching mutated nested provider credentials: %v", got)
				}
			}
			selected := ""
			if tt.carry {
				selected = cn.ID
			}
			if got := next.Subscriptions[0]; got.Selected != selected || got.SelectionRequired == tt.carry {
				t.Fatalf("staged pin = %+v, want selected %q and selection required %v", got, selected, !tt.carry)
			}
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
