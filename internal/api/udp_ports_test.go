package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/require"
)

func TestUDPPortGroupPortableBackup(t *testing.T) {
	s, d := newServer()
	source := `schema_version: 2
intercept: {mode: tproxy}
groups:
  - {name: Work, target: direct, entries: [work.example]}
  - {name: Media, target: direct, udp_ports: ["3478", "50000-50100"]}
  - {name: Paused, target: direct, udp_ports: ["3479"], disabled: true}
`
	h := s.Handler()
	preview := httptest.NewRecorder()
	h.ServeHTTP(preview, yamlImportRequest(strings.NewReader(source), s.Token))
	require.Equal(t, http.StatusOK, preview.Code, "preview: %s", preview.Body)
	require.Zero(t, d.applyCalls)
	w := do(t, h, http.MethodPut, "/api/config", preview.Body.String(), s.Token, lan)
	require.Equal(t, http.StatusOK, w.Code, "apply: %s", w.Body)
	backup := do(t, h, http.MethodGet, "/api/config/yaml", "", s.Token, lan)
	require.Equal(t, http.StatusOK, backup.Code, "backup: %s", backup.Body)
	fresh, state := newServer()
	restored := httptest.NewRecorder()
	fresh.Handler().ServeHTTP(restored, yamlImportRequest(bytes.NewReader(backup.Body.Bytes()), fresh.Token))
	var cfg model.Config
	require.Equal(t, http.StatusOK, restored.Code, "restore: %s", restored.Body)
	require.NoError(t, json.Unmarshal(restored.Body.Bytes(), &cfg), "restore: %s", restored.Body)
	require.Len(t, cfg.Groups, 3, "restore groups")
	require.Zero(t, state.applyCalls)
	require.Equal(t, []string{"work.example"}, cfg.Groups[0].Entries, "round trip changed groups: %+v", cfg.Groups)
	require.Equal(t, "Media", cfg.Groups[1].Name, "round trip changed groups: %+v", cfg.Groups)
	require.False(t, cfg.Groups[1].Disabled, "round trip changed groups: %+v", cfg.Groups)
	require.Equal(t, []string{"3478", "50000-50100"}, cfg.Groups[1].UDPPorts, "round trip changed groups: %+v", cfg.Groups)
	require.Equal(t, "Paused", cfg.Groups[2].Name, "round trip changed groups: %+v", cfg.Groups)
	require.True(t, cfg.Groups[2].Disabled, "round trip changed groups: %+v", cfg.Groups)
	require.Equal(t, []string{"3479"}, cfg.Groups[2].UDPPorts, "round trip changed groups: %+v", cfg.Groups)
}

func TestUDPPortGroupRejectsRedirectYAMLPreview(t *testing.T) {
	s, d := newServer()
	preview := httptest.NewRecorder()
	s.Handler().ServeHTTP(preview, yamlImportRequest(strings.NewReader(`intercept: {mode: redirect}
groups: [{name: Media, target: direct, udp_ports: ["3478"]}]
`), s.Token))
	require.Equal(t, http.StatusBadRequest, preview.Code, "preview: %s", preview.Body)
	require.Contains(t, preview.Body.String(), "requires TPROXY")
	require.Zero(t, d.applyCalls)
}

func TestUDPPortGroupApplyRejectsRedirectWithoutChangingLiveConfig(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	initial := d.cfg
	body := `{"intercept":{"mode":"redirect"},"groups":[{"name":"UDP","target":"direct","udp_ports":["3478"]}]}`
	w := do(t, h, http.MethodPut, "/api/config", body, s.Token, lan)
	require.Equal(t, http.StatusUnprocessableEntity, w.Code, "invalid apply: %s", w.Body)
	require.Contains(t, w.Body.String(), "requires TPROXY")
	require.Same(t, initial, d.cfg, "live config changed")
	body = strings.Replace(body, `"target":"direct"`, `"target":"direct","disabled":true`, 1)
	w = do(t, h, http.MethodPut, "/api/config", body, s.Token, lan)
	require.Equal(t, http.StatusOK, w.Code, "disabled apply: %s", w.Body)
	require.Len(t, d.cfg.Groups, 1, "groups: %+v", d.cfg.Groups)
	require.True(t, d.cfg.Groups[0].Disabled, "groups: %+v", d.cfg.Groups)
	require.Equal(t, []string{"3478"}, d.cfg.Groups[0].UDPPorts, "groups: %+v", d.cfg.Groups)
}
