package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/stretchr/testify/require"
)

func TestDirectSourcesAPI(t *testing.T) {
	s, d := newServer()
	const peer = "192.168.7.10:12345"
	const path = "/api/direct-sources"
	h := s.Handler()
	require.Equal(t, http.StatusUnauthorized, do(t, h, http.MethodGet, path, "", "", peer).Code, "unauthenticated inventory")
	require.Equal(t, http.StatusForbidden, do(t, h, http.MethodGet, path, "", s.Token, "198.51.100.10:12345").Code, "public inventory request")
	want := []daemon.DirectSourceAddress{
		{Address: "192.0.2.90", Interface: "eth3"},
		{Address: "2001:db8::90", Interface: "eth3"},
	}
	d.directSources = want
	w := do(t, h, http.MethodGet, path, "", s.Token, peer)
	var got []daemon.DirectSourceAddress
	require.Equal(t, http.StatusOK, w.Code, "inventory headers %v, body %s", w.Header(), w.Body)
	require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got), "body %s", w.Body)
	require.Equal(t, want, got)
	require.Contains(t, w.Body.String(), `"interface":"eth3"`)
	d.directSources = nil
	w = do(t, h, http.MethodGet, path, "", s.Token, peer)
	require.Equal(t, http.StatusOK, w.Code, "empty inventory: %s", w.Body)
	require.Equal(t, "[]", strings.TrimSpace(w.Body.String()), "empty inventory")
	d.directSourcesErr = errors.New("private inventory failure")
	w = do(t, h, http.MethodGet, path, "", s.Token, peer)
	require.Equal(t, http.StatusServiceUnavailable, w.Code, "unavailable inventory: %s", w.Body)
	require.NotContains(t, w.Body.String(), "private", "unavailable inventory")
}

func TestDirectSourceDryRun(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	const draft = `{"clients":[{"name":"Local device","mac":"02:00:00:00:00:01","direct_source_ipv6":"2001:0DB8::90"}]}`
	preview := func() (int, string) {
		w := do(t, h, http.MethodPost, "/api/config/validate", draft, s.Token, "192.168.7.10:12345")
		return w.Code, w.Body.String()
	}
	code, body := preview()
	require.Equal(t, http.StatusUnprocessableEntity, code, "nonlocal dry-run: %s", body)
	require.Contains(t, body, "clients[0].direct_source_ipv6")
	require.Contains(t, body, "2001:db8::90")
	d.directSources = []daemon.DirectSourceAddress{{Address: "2001:db8::90", Interface: "eth3"}}
	code, body = preview()
	require.Equal(t, http.StatusOK, code, "local dry-run: %s", body)
	require.Zero(t, d.applyCalls, "dry-run changed the applied configuration")
	require.Empty(t, d.Config().Clients, "dry-run changed the applied configuration")
}

func TestDirectSourceBackupAndRedaction(t *testing.T) {
	s, d := newServer()
	d.cfg.Networks = []model.Network{{
		Name: "LAN", CIDR: "198.51.100.0/24", Mode: model.ModeSplit,
		DirectSourceIPv4: "192.0.2.90", DirectSourceIPv6: "2001:db8::90",
	}}
	d.cfg.Clients = []model.Client{{
		Name: "Client", MAC: "02:00:00:00:00:01", DirectSourceIPv4: "192.0.2.78", DirectSourceIPv6: "system",
	}}
	h := s.Handler()
	backup := do(t, h, http.MethodGet, "/api/config/yaml", "", s.Token, lan)
	got := previewYAMLBackup(t, h, backup, s.Token)
	require.Equal(t, d.cfg.Networks, got.Networks, "backup lost Direct sources")
	require.Equal(t, d.cfg.Clients, got.Clients, "backup lost Direct sources")
	support := do(t, h, http.MethodGet, "/api/config/yaml?redacted=1", "", s.Token, lan)
	require.Equal(t, http.StatusOK, support.Code, "support YAML: %s", support.Body)
	require.NotContains(t, support.Body.String(), "direct_source_", "support YAML exposed Direct sources")
}
