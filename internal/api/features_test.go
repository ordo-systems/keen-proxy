package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/catalog"
	"github.com/ordo-systems/keen-proxy/internal/domain/filterlist"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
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

func TestPresetPreviewPreservesMissingMember(t *testing.T) {
	s, d := newServer()
	cfg := d.cfg.Clone()
	cfg.Subscriptions = []model.Subscription{{ID: "feed", URL: "https://provider.example/list", Mode: model.SubscriptionAuto}}
	cfg.Groups = []model.Group{{Name: "Steam", Target: "feed", SubscriptionMember: "gone", Preset: &model.Preset{ID: "steam", Version: "old"}}}
	raw, err := json.Marshal(map[string]any{"config": cfg, "id": "steam", "target": "direct", "index": 0})
	if err != nil {
		t.Fatal(err)
	}
	w := do(t, s.Handler(), "POST", "/api/presets/preview", string(raw), "secret", lan)
	var got struct{ Config model.Config }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || len(got.Config.Groups) != 1 {
		t.Fatal(w.Code, w.Body.String())
	}
	g := got.Config.Groups[0]
	if g.Target != "feed" || g.SubscriptionMember != "gone" || d.applied != nil {
		t.Fatal("preview lost the pin or applied the draft")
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

func TestDNSCheckRequiresSameOriginJSON(t *testing.T) {
	s, d := newServer()
	d.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
	h := s.Handler()
	for _, tt := range []struct {
		name, origin, contentType string
		status                    int
	}{
		{"same origin", routerOrigin, "application/json", http.StatusOK},
		{"cross origin", "http://unrelated.example", "application/json", http.StatusForbidden},
		{"non-JSON body", routerOrigin, "text/plain", http.StatusUnsupportedMediaType},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/api/dns/check", strings.NewReader("{}"))
			r.Host, r.RemoteAddr = routerHost, lan
			r.Header.Set("Origin", tt.origin)
			r.Header.Set("Content-Type", tt.contentType)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tt.status {
				t.Fatalf("status = %d, want %d: %s", w.Code, tt.status, w.Body)
			}
		})
	}
}

type scopedFeatureDaemon struct {
	*fakeDaemon
	available bool
	retryable bool
	probes    int
}

func (d *scopedFeatureDaemon) DNSInfo() daemon.DNSInfo { return daemon.DNSInfo{} }
func (d *scopedFeatureDaemon) FilterStatus() []filterlist.State {
	return nil
}
func (d *scopedFeatureDaemon) RefreshFilters(context.Context) error { return nil }
func (d *scopedFeatureDaemon) CheckDNS(context.Context, *model.Config) (daemon.DNSCheck, error) {
	return daemon.DNSCheck{}, nil
}
func (d *scopedFeatureDaemon) OpenWrtScopeCapability(context.Context) (bool, bool) {
	d.probes++
	return d.available, d.retryable
}

func TestFeaturesOpenWrtScopeAvailability(t *testing.T) {
	s, fake := newServer()
	d := &scopedFeatureDaemon{fakeDaemon: fake, available: true}
	s.D = d
	h := s.Handler()

	features := func(path string) map[string]any {
		t.Helper()
		w := do(t, h, "GET", path, "", "secret", lan)
		if w.Code != 200 {
			t.Fatalf("features: %d %s", w.Code, w.Body.String())
		}
		var got map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		return got
	}

	const scopeFeatures = "/api/features?openwrt_scope=1"
	if got := features("/api/features"); got["openwrt_scope_available"] != nil || d.probes != 0 {
		t.Fatalf("ordinary features probed OpenWrt capability: %v, probes = %d", got["openwrt_scope_available"], d.probes)
	}
	if got := features(scopeFeatures); got["openwrt_scope_available"] != true || d.probes != 1 {
		t.Fatalf("available field = %v, probes = %d", got["openwrt_scope_available"], d.probes)
	}
	if w := do(t, h, "GET", "/api/status", "", "secret", lan); w.Code != 200 || d.probes != 1 {
		t.Fatalf("status probed OpenWrt capability: code %d, probes %d", w.Code, d.probes)
	}
	d.available = false
	if got := features(scopeFeatures); got["openwrt_scope_available"] != nil || d.probes != 2 {
		t.Fatalf("failed probe field = %v, probes = %d", got["openwrt_scope_available"], d.probes)
	}
	d.retryable = true
	if got := features(scopeFeatures); got["openwrt_scope_probe_failed"] != true || got["openwrt_scope_available"] != nil {
		t.Fatalf("native probe failure did not advertise retry: %v", got)
	}

	s.D = fake
	if got := features(scopeFeatures); got["openwrt_scope_available"] != nil {
		t.Fatalf("old daemon field = %v", got["openwrt_scope_available"])
	}
}
