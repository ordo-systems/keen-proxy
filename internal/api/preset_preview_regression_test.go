package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/catalog"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestPresetPreviewAppendAndReplace(t *testing.T) {
	original := catalog.Presets
	t.Cleanup(func() { catalog.Presets = original })
	catalog.Presets = []catalog.Preset{{
		ID: "fixture", Name: "Catalog name",
		Domains:  []string{"new.example", "off.example", "excluded.example"},
		Prefixes: []string{"192.0.2.20/32"},
	}}

	d := &fakeDaemon{cfg: &model.Config{Groups: []model.Group{{Name: "Live only", Target: "direct"}}}}
	const token = "preview-test-token"
	h := (&Server{D: d, Token: token}).Handler()
	liveBefore, err := json.Marshal(d.cfg)
	if err != nil {
		t.Fatal(err)
	}
	request := func(t *testing.T, body string) *httptest.ResponseRecorder {
		t.Helper()
		w := doAt(t, h, "panel.localhost", http.MethodPost, "/api/presets/preview", body, token, "127.0.0.1:5000")
		liveAfter, err := json.Marshal(d.cfg)
		if err != nil || !bytes.Equal(liveAfter, liveBefore) || d.applyCalls != 0 {
			t.Fatalf("preview changed live state: %s (%d Apply calls, marshal error %v)", liveAfter, d.applyCalls, err)
		}
		return w
	}

	const draft = `{"api":{"listen":"127.0.0.1:18087"},"groups":[
		{"name":"Local name","target":"block","disabled":true,
		 "entries":["old.example","manual.example"],"disabled_entries":["off.example"],
		 "preset":{"id":"fixture","version":"old","base":["old.example","off.example","excluded.example"],"auto_update":true}},
		{"name":"Manual group","target":"direct","entries":["unchanged.example"]},
		{"name":"Other preset","target":"block","entries":["other.example"],
		 "preset":{"id":"other","version":"other-version","base":["other.example"]}}
	]}`
	const prefix = `{"config":` + draft + `,`
	for _, tc := range []struct{ name, body, message string }{
		{"malformed before lookup", prefix + `"id":"missing","index":"0"}`, "config and id required"},
		{"absent config before lookup", `{"id":"missing","index":-1}`, "config and id required"},
		{"trailing value", prefix + `"id":"fixture","target":"direct"} {}`, "config and id required"},
		{"unknown before index", prefix + `"id":"missing","index":-1}`, "unknown preset"},
		{"negative index", prefix + `"id":"fixture","index":-1}`, "group index out of range"},
		{"index at length", prefix + `"id":"fixture","index":3}`, "group index out of range"},
		{"manual group", prefix + `"id":"fixture","index":1}`, "different group preset"},
		{"mismatched preset", prefix + `"id":"fixture","index":2}`, "different group preset"},
		{"invalid draft after merge", prefix + `"id":"fixture","target":"missing"}`,
			"invalid configuration:\n  groups[3] \"Catalog name\": unknown target \"missing\""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := request(t, tc.body)
			var body map[string]string
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil ||
				w.Code != http.StatusBadRequest || !reflect.DeepEqual(body, map[string]string{"error": tc.message}) {
				t.Fatalf("response = %d %s; want 400 with error %q", w.Code, w.Body, tc.message)
			}
		})
	}

	const revision = "sha256-37a4da8971d98976e79bb499cc44073b07db48e5b6e4743a383663425a4704be"
	manual := model.Group{Name: "Manual group", Target: "direct", Entries: []string{"unchanged.example"}}
	other := model.Group{Name: "Other preset", Target: "block", Entries: []string{"other.example"},
		Preset: &model.Preset{ID: "other", Version: "other-version", Base: []string{"other.example"}}}
	local := model.Group{Name: "Local name", Target: "block", Disabled: true,
		Entries: []string{"old.example", "manual.example"}, DisabledEntries: []string{"off.example"},
		Preset: &model.Preset{ID: "fixture", Version: "old", Base: []string{"old.example", "off.example", "excluded.example"}, AutoUpdate: true}}
	bundledEntries := []string{"192.0.2.20/32", "excluded.example", "new.example", "off.example"}
	appended := model.Group{Name: "Catalog name", Target: "direct", Entries: bundledEntries,
		Preset: &model.Preset{ID: "fixture", Version: revision, Base: bundledEntries}}
	replaced := model.Group{Name: "Local name", Target: "block", Disabled: true,
		Entries: []string{"192.0.2.20/32", "manual.example", "new.example", "off.example"}, DisabledEntries: []string{"off.example"},
		Preset: &model.Preset{ID: "fixture", Version: revision, Base: bundledEntries, AutoUpdate: true}}

	for _, tc := range []struct {
		name, body string
		groups     []model.Group
		diff       catalog.Diff
	}{
		{"append", prefix + `"id":"fixture","target":"direct","index":null,"include_prefixes":false}`,
			[]model.Group{local, manual, other, appended}, catalog.Diff{Added: bundledEntries, Removed: []string{}}},
		{"replace", prefix + `"id":"fixture","target":"ignored","index":0}`,
			[]model.Group{replaced, manual, other}, catalog.Diff{Added: []string{"192.0.2.20/32", "new.example", "off.example"}, Removed: []string{"old.example"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := request(t, tc.body)
			var got struct {
				Config model.Config `json:"config"`
				Diff   catalog.Diff `json:"diff"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusOK {
				t.Fatalf("preview response = %d %s (decode error %v)", w.Code, w.Body, err)
			}
			if got.Config.SchemaVersion != 1 || got.Config.API.Listen != "127.0.0.1:18087" {
				t.Fatalf("preview lost draft settings or defaults: schema=%d api.listen=%q", got.Config.SchemaVersion, got.Config.API.Listen)
			}
			if !reflect.DeepEqual(got.Config.Groups, tc.groups) || !reflect.DeepEqual(got.Diff, tc.diff) {
				t.Fatalf("group order, draft merge, or entry diff mismatch: %s", w.Body)
			}
		})
	}
}
