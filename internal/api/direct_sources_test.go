package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestDirectSourcesAPI(t *testing.T) {
	s, d := newServer()
	const peer = "192.168.7.10:12345"
	const path = "/api/direct-sources"
	h := s.Handler()
	if w := do(t, h, http.MethodGet, path, "", "", peer); w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated inventory returned %d", w.Code)
	}
	if w := do(t, h, http.MethodGet, path, "", s.Token, "198.51.100.10:12345"); w.Code != http.StatusForbidden {
		t.Fatalf("public inventory request returned %d", w.Code)
	}
	want := []daemon.DirectSourceAddress{
		{Address: "192.0.2.90", Interface: "eth3"},
		{Address: "2001:db8::90", Interface: "eth3"},
	}
	d.directSources = want
	w := do(t, h, http.MethodGet, path, "", s.Token, peer)
	var got []daemon.DirectSourceAddress
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" ||
		json.Unmarshal(w.Body.Bytes(), &got) != nil || !slices.Equal(got, want) ||
		!strings.Contains(w.Body.String(), `"interface":"eth3"`) {
		t.Fatalf("inventory returned %d, headers %v, body %s", w.Code, w.Header(), w.Body)
	}
	d.directSources = nil
	if w := do(t, h, http.MethodGet, path, "", s.Token, peer); w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != "[]" {
		t.Fatalf("empty inventory returned %d: %s", w.Code, w.Body)
	}
	d.directSourcesErr = errors.New("private inventory failure")
	if w := do(t, h, http.MethodGet, path, "", s.Token, peer); w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "private") {
		t.Fatalf("unavailable inventory returned %d: %s", w.Code, w.Body)
	}
}

func TestDirectSourceDryRun(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	const draft = `{"clients":[{"name":"Local device","mac":"02:00:00:00:00:01","direct_source_ipv6":"2001:0DB8::90"}]}`
	preview := func() (int, string) {
		w := do(t, h, http.MethodPost, "/api/config/validate", draft, s.Token, "192.168.7.10:12345")
		return w.Code, w.Body.String()
	}
	if code, body := preview(); code != http.StatusUnprocessableEntity || !strings.Contains(body, "clients[0].direct_source_ipv6") || !strings.Contains(body, "2001:db8::90") {
		t.Fatalf("nonlocal dry-run returned %d: %s", code, body)
	}
	d.directSources = []daemon.DirectSourceAddress{{Address: "2001:db8::90", Interface: "eth3"}}
	if code, body := preview(); code != http.StatusOK {
		t.Fatalf("local dry-run returned %d: %s", code, body)
	}
	if d.applyCalls != 0 || len(d.Config().Clients) != 0 {
		t.Fatal("dry-run changed the applied configuration")
	}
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
	if !slices.Equal(got.Networks, d.cfg.Networks) || !slices.Equal(got.Clients, d.cfg.Clients) {
		t.Fatalf("backup lost Direct sources: networks=%+v clients=%+v", got.Networks, got.Clients)
	}
	support := do(t, h, http.MethodGet, "/api/config/yaml?redacted=1", "", s.Token, lan)
	if support.Code != http.StatusOK || strings.Contains(support.Body.String(), "direct_source_") {
		t.Fatalf("support YAML exposed Direct sources: status=%d body=%s", support.Code, support.Body)
	}
}
