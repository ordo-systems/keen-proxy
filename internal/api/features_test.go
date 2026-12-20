package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/catalog"
	"github.com/ordo-systems/keen-proxy/internal/domain/filterlist"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/stretchr/testify/require"
)

func TestCatalogAndPresetPreview(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	for _, path := range []string{"/api/catalog", "/api/features"} {
		w := do(t, h, "GET", path, "", "", lan)
		require.Equal(t, http.StatusUnauthorized, w.Code, path)
	}
	w := do(t, h, "GET", "/api/catalog", "", "secret", lan)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "Steam")
	req := map[string]any{"config": d.cfg, "id": "steam", "target": "direct"}
	raw, _ := json.Marshal(req)
	w = do(t, h, "POST", "/api/presets/preview", string(raw), "secret", lan)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Nil(t, d.applied, "preview changed live config")
	require.Empty(t, d.cfg.Groups, "preview changed live config")
	require.Contains(t, w.Body.String(), "steampowered.com")
}

func TestPresetPreviewPreservesMissingMember(t *testing.T) {
	s, d := newServer()
	cfg := d.cfg.Clone()
	cfg.Subscriptions = []model.Subscription{{ID: "feed", URL: "https://provider.example/list", Mode: model.SubscriptionAuto}}
	cfg.Groups = []model.Group{{Name: "Steam", Target: "feed", SubscriptionMember: "gone", Preset: &model.Preset{ID: "steam", Version: "old"}}}
	raw, err := json.Marshal(map[string]any{"config": cfg, "id": "steam", "target": "direct", "index": 0})
	require.NoError(t, err)
	w := do(t, s.Handler(), "POST", "/api/presets/preview", string(raw), "secret", lan)
	var got struct{ Config model.Config }
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got), w.Body.String())
	require.Len(t, got.Config.Groups, 1, w.Body.String())
	g := got.Config.Groups[0]
	require.Equal(t, "feed", g.Target, "preview lost the pin")
	require.Equal(t, "gone", g.SubscriptionMember, "preview lost the pin")
	require.Nil(t, d.applied, "preview applied the draft")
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
			require.NoError(t, err)
			w := do(t, h, "POST", "/api/presets/preview", string(raw), "secret", lan)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			var got struct {
				Config model.Config `json:"config"`
				Diff   catalog.Diff `json:"diff"`
			}
			require.NoError(t, json.NewDecoder(w.Body).Decode(&got))
			require.Len(t, got.Config.Groups, 1, "preview groups: %+v", got.Config.Groups)
			g := got.Config.Groups[0]
			want := []string{"192.0.2.20/32", "discord.example"}
			require.NotNil(t, g.Preset, "preview group: %+v", g)
			require.False(t, g.Preset.AutoUpdate, "preview preset: %+v", g.Preset)
			require.Equal(t, canonical.Preset.Version, g.Preset.Version, "preview preset: %+v", g.Preset)
			require.Equal(t, want, g.Entries, "preview group: %+v", g)
			require.Equal(t, want, g.Preset.Base, "preview preset: %+v", g.Preset)
			require.Equal(t, want, got.Diff.Added, "preview diff: %+v", got.Diff)
			require.Empty(t, got.Diff.Removed, "preview diff: %+v", got.Diff)
		})
	}
	require.Nil(t, d.applied, "preview changed live config")
	require.Empty(t, d.cfg.Groups, "preview changed live config")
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
			require.Equal(t, tt.status, w.Code, "body: %s", w.Body)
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
		require.Equal(t, http.StatusOK, w.Code, "features: %s", w.Body.String())
		var got map[string]any
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
		return got
	}

	const scopeFeatures = "/api/features?openwrt_scope=1"
	got := features("/api/features")
	require.Nil(t, got["openwrt_scope_available"], "ordinary features probed OpenWrt capability")
	require.Zero(t, d.probes, "ordinary features probed OpenWrt capability")

	got = features(scopeFeatures)
	require.Equal(t, true, got["openwrt_scope_available"])
	require.Equal(t, 1, d.probes)

	w := do(t, h, "GET", "/api/status", "", "secret", lan)
	require.Equal(t, http.StatusOK, w.Code)
	require.Equal(t, 1, d.probes, "status probed OpenWrt capability")

	d.available = false
	got = features(scopeFeatures)
	require.Nil(t, got["openwrt_scope_available"])
	require.Equal(t, 2, d.probes)

	d.retryable = true
	got = features(scopeFeatures)
	require.Equal(t, true, got["openwrt_scope_probe_failed"], "native probe failure did not advertise retry: %v", got)
	require.Nil(t, got["openwrt_scope_available"])

	s.D = fake
	got = features(scopeFeatures)
	require.Nil(t, got["openwrt_scope_available"])
}
