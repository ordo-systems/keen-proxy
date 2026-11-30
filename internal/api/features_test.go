package api

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/catalog"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

func TestCatalogAndPresetPreview(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	for _, path := range []string{"/api/catalog", "/api/features"} {
		if w := do(t, h, "GET", path, "", "", lan); w.Code != 401 {
			t.Fatal(path, w.Code)
		}
	}
	w := do(t, h, "GET", "/api/catalog", "", "secret", lan)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Steam") {
		t.Fatal(w.Code, w.Body.String())
	}
	req := map[string]any{"config": d.cfg, "id": "steam", "target": "direct"}
	raw, _ := json.Marshal(req)
	w = do(t, h, "POST", "/api/presets/preview", string(raw), "secret", lan)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if d.applied != nil || len(d.cfg.Groups) != 0 {
		t.Fatal("preview changed live config")
	}
	if !strings.Contains(w.Body.String(), "steampowered.com") {
		t.Fatal(w.Body.String())
	}
}

func TestPresetPreviewIncludesCatalogPrefixes(t *testing.T) {
	original := catalog.Presets
	t.Cleanup(func() { catalog.Presets = original })
	p := catalog.Preset{ID: "discord", Name: "Discord", Domains: []string{"discord.example"}, Prefixes: []string{"192.0.2.20/32"}}
	catalog.Presets = []catalog.Preset{p}
	canonical, _ := catalog.Update(model.Group{}, p)
	s, d := newServer()
	h := s.Handler()
	for _, tc := range []struct {
		name            string
		includePrefixes any
	}{
		{"panel request", nil},
		{"legacy true", true},
		{"legacy false", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := map[string]any{"config": d.cfg, "id": p.ID, "target": "direct"}
			if tc.includePrefixes != nil {
				req["include_prefixes"] = tc.includePrefixes
			}
			raw, err := json.Marshal(req)
			if err != nil {
				t.Fatal(err)
			}
			w := do(t, h, "POST", "/api/presets/preview", string(raw), "secret", lan)
			if w.Code != 200 {
				t.Fatal(w.Code, w.Body.String())
			}
			var got struct {
				Config model.Config `json:"config"`
				Diff   catalog.Diff `json:"diff"`
			}
			if err := json.NewDecoder(w.Body).Decode(&got); err != nil {
				t.Fatal(err)
			}
			if len(got.Config.Groups) != 1 {
				t.Fatalf("preview groups: %+v", got.Config.Groups)
			}
			g := got.Config.Groups[0]
			want := []string{"192.0.2.20/32", "discord.example"}
			if g.Preset == nil || g.Preset.AutoUpdate || g.Preset.Version != canonical.Preset.Version ||
				!slices.Equal(g.Entries, want) || !slices.Equal(g.Preset.Base, want) ||
				!slices.Equal(got.Diff.Added, want) || len(got.Diff.Removed) != 0 {
				t.Fatalf("preview group: %+v (preset %+v, diff %+v)", g, g.Preset, got.Diff)
			}
		})
	}
	if d.applied != nil || len(d.cfg.Groups) != 0 {
		t.Fatal("preview changed live config")
	}
}
