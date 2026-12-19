package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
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
	if preview.Code != http.StatusOK || d.applyCalls != 0 {
		t.Fatalf("preview: %d %s, apply calls=%d", preview.Code, preview.Body, d.applyCalls)
	}
	if w := do(t, h, http.MethodPut, "/api/config", preview.Body.String(), s.Token, lan); w.Code != http.StatusOK {
		t.Fatalf("apply: %d %s", w.Code, w.Body)
	}
	backup := do(t, h, http.MethodGet, "/api/config/yaml", "", s.Token, lan)
	if backup.Code != http.StatusOK {
		t.Fatalf("backup: %d %s", backup.Code, backup.Body)
	}
	fresh, state := newServer()
	restored := httptest.NewRecorder()
	fresh.Handler().ServeHTTP(restored, yamlImportRequest(bytes.NewReader(backup.Body.Bytes()), fresh.Token))
	var cfg model.Config
	if err := json.Unmarshal(restored.Body.Bytes(), &cfg); restored.Code != http.StatusOK || err != nil || len(cfg.Groups) != 3 || state.applyCalls != 0 {
		t.Fatalf("restore: %d %s (%v); apply calls=%d", restored.Code, restored.Body, err, state.applyCalls)
	}
	if !slices.Equal(cfg.Groups[0].Entries, []string{"work.example"}) ||
		cfg.Groups[1].Name != "Media" || cfg.Groups[1].Disabled || !slices.Equal(cfg.Groups[1].UDPPorts, []string{"3478", "50000-50100"}) ||
		cfg.Groups[2].Name != "Paused" || !cfg.Groups[2].Disabled || !slices.Equal(cfg.Groups[2].UDPPorts, []string{"3479"}) {
		t.Fatalf("round trip changed groups: %+v", cfg.Groups)
	}
}

func TestUDPPortGroupRejectsRedirectYAMLPreview(t *testing.T) {
	s, d := newServer()
	preview := httptest.NewRecorder()
	s.Handler().ServeHTTP(preview, yamlImportRequest(strings.NewReader(`intercept: {mode: redirect}
groups: [{name: Media, target: direct, udp_ports: ["3478"]}]
`), s.Token))
	if preview.Code != http.StatusBadRequest || !strings.Contains(preview.Body.String(), "requires TPROXY") || d.applyCalls != 0 {
		t.Fatalf("preview: %d %s, apply calls=%d", preview.Code, preview.Body, d.applyCalls)
	}
}

func TestUDPPortGroupApplyRejectsRedirectWithoutChangingLiveConfig(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	initial := d.cfg
	body := `{"intercept":{"mode":"redirect"},"groups":[{"name":"UDP","target":"direct","udp_ports":["3478"]}]}`
	if w := do(t, h, http.MethodPut, "/api/config", body, s.Token, lan); w.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(w.Body.String(), "requires TPROXY") || d.cfg != initial {
		t.Fatalf("invalid apply: %d %s; live config changed=%v", w.Code, w.Body, d.cfg != initial)
	}
	body = strings.Replace(body, `"target":"direct"`, `"target":"direct","disabled":true`, 1)
	if w := do(t, h, http.MethodPut, "/api/config", body, s.Token, lan); w.Code != http.StatusOK ||
		len(d.cfg.Groups) != 1 || !d.cfg.Groups[0].Disabled || !slices.Equal(d.cfg.Groups[0].UDPPorts, []string{"3478"}) {
		t.Fatalf("disabled apply: %d %s; groups=%+v", w.Code, w.Body, d.cfg.Groups)
	}
}
