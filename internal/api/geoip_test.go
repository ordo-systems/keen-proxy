package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/demo"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGeoEndpoints(t *testing.T) {
	cfg := &model.Config{}
	cfg.Defaults()
	s := &Server{D: demo.New(cfg), Token: "secret"}
	h := s.Handler()
	require.Equal(t, http.StatusUnauthorized, do(t, h, "POST", "/api/geoip/lookup", `{"ip":"77.88.8.8"}`, "", lan).Code, "authorization required")
	for _, body := range []string{`{"ip":"example.com"}`, `{"ip":"fe80::1%eth0"}`, `{"ip":"1.1.1.1","extra":1}`} {
		assert.Equal(t, http.StatusBadRequest, do(t, h, "POST", "/api/geoip/lookup", body, "secret", lan).Code, body)
	}
	w := do(t, h, "POST", "/api/geoip/lookup", `{"ip":"77.88.8.8"}`, "secret", lan)
	require.Equal(t, http.StatusOK, w.Code, "enabled: %s", w.Body)
	var res daemon.GeoLookup
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &res), "enabled: %s", w.Body)
	require.Equal(t, "RU", res.Country, "enabled: %s", w.Body)
	require.Equal(t, "dbip", res.Database, "enabled: %s", w.Body)
	require.Len(t, res.Results, 1, "enabled: %s", w.Body)
	// A disabled database is tested only on request and only after a download.
	w = do(t, h, "POST", "/api/geoip/lookup", `{"ip":"77.88.8.8","id":"loyalsoldier"}`, "secret", lan)
	require.Contains(t, w.Body.String(), "not downloaded", "before download")
	w = do(t, h, "POST", "/api/geoip/update", `{"id":"loyalsoldier"}`, "secret", lan)
	require.Equal(t, http.StatusOK, w.Code, "download: %s", w.Body)
	require.Contains(t, w.Body.String(), `"demo":true`, "download")
	w = do(t, h, "POST", "/api/geoip/lookup", `{"ip":"77.88.8.8","id":"loyalsoldier"}`, "secret", lan)
	res = daemon.GeoLookup{}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &res), "disabled database: %s", w.Body)
	require.Equal(t, "RU", res.Country, "disabled database: %s", w.Body)
	require.NotEmpty(t, res.Results, "disabled database: %s", w.Body)
	require.False(t, res.Results[0].Enabled, "disabled database: %s", w.Body)
	require.Equal(t, http.StatusBadRequest, do(t, h, "POST", "/api/geoip/lookup", `{"ip":"77.88.8.8","id":"nope"}`, "secret", lan).Code, "unknown database")
	w = do(t, h, "GET", "/api/geoip", "", "secret", lan)
	var list geoResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &list), "list: %s", w.Body)
	require.Len(t, list.Databases, len(cfg.GeoIP.Databases), "list: %s", w.Body)
	require.True(t, list.Demo, "list: %s", w.Body)
	w = do(t, h, "GET", "/api/catalog", "", "secret", lan)
	require.Contains(t, w.Body.String(), `"geoip":[{"id":"dbip"`, "catalog")
}

func TestDemoGeoUpdateHonorsCarrier(t *testing.T) {
	cfg := &model.Config{Connections: []model.Connection{
		{ID: "edge", Type: model.ConnSingBox, Detour: "carrier", Fallback: model.TargetDirect, Outbound: map[string]any{
			"type": "trojan", "server": "10.77.0.7", "server_port": 443, "password": "example-password",
		}},
		{ID: "carrier", Type: model.ConnSingBox, Disabled: true, Outbound: map[string]any{"type": "direct", "bind_interface": "tun0"}},
	}, GeoIP: model.GeoIP{DownloadVia: "edge", Databases: []model.GeoIPDatabase{
		{ID: "remote", Enabled: true, URL: "https://geo.example/db.mmdb"},
		{ID: "local", File: "/opt/etc/demo.mmdb"},
	}}}
	cfg.Defaults()
	require.NoError(t, cfg.Validate())
	d := demo.New(cfg)
	h := (&Server{D: d, Token: "secret"}).Handler()
	update := func(body string) geoResponse {
		t.Helper()
		w := do(t, h, "POST", "/api/geoip/update", body, "secret", lan)
		require.Equal(t, http.StatusOK, w.Code, "update: %s", w.Body)
		var res geoResponse
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &res), "update: %s", w.Body)
		require.True(t, res.Demo, "update: %s", w.Body)
		require.GreaterOrEqual(t, len(res.Databases), 2, "update: %s", w.Body)
		return res
	}

	blocked := update(`{}`)
	require.Contains(t, blocked.Error, `"edge": detour carrier is unavailable`, "blocked remote source: %+v", blocked)
	require.False(t, blocked.Databases[0].Present, "blocked remote source: %+v", blocked)
	require.False(t, blocked.Databases[0].Loaded, "blocked remote source: %+v", blocked)
	local := update(`{"id":"local"}`)
	info := local.Databases[1]
	require.Empty(t, local.Error, "local fixture: %+v", local)
	require.True(t, info.Present, "local fixture: %+v", local)
	require.True(t, info.Local, "local fixture: %+v", local)
	require.True(t, info.Updated.IsZero(), "local fixture: %+v", local)
	result, err := d.LookupGeo(netip.MustParseAddr("77.88.8.8"), "local")
	require.NoError(t, err, "local lookup: %+v", result)
	require.Equal(t, "RU", result.Country, "local lookup: %+v", result)

	draft := d.Config()
	draft.Connections[1].Disabled = false
	require.NoError(t, d.Apply(context.Background(), draft))
	info = d.GeoDatabases()[0]
	require.True(t, info.Present, "remote source after applying an available carrier: %+v", info)
	require.True(t, info.Loaded, "remote source after applying an available carrier: %+v", info)
}
