package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestPreviousConfigStorage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	s := &Server{D: daemon.New(daemon.Options{ConfigPath: path}), Token: "secret"}
	h := s.Handler()
	get := func(want int) *httptest.ResponseRecorder {
		t.Helper()
		w := do(t, h, http.MethodGet, "/api/config/previous", "", s.Token, lan)
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("previous: got %d %q %s; want %d no-store", w.Code, w.Header().Get("Cache-Control"), w.Body, want)
		}
		return w
	}

	cfg, err := model.Parse([]byte("groups: [{name: Before, target: direct, entries: [before.example.org]}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := configstore.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	get(http.StatusNotFound)

	cfg.Groups[0].Name = "Current"
	if err := configstore.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	w := get(http.StatusOK)
	var saved model.Config
	if err := json.Unmarshal(w.Body.Bytes(), &saved); err != nil || len(saved.Groups) != 1 || saved.Groups[0].Name != "Before" {
		t.Fatalf("previous revision: %+v (%v)", saved.Groups, err)
	}

	snapshots, err := filepath.Glob(filepath.Join(path+".store", "snapshot-*.yaml"))
	if err != nil || len(snapshots) != 1 {
		t.Fatalf("expected one referenced snapshot: %v (%v)", snapshots, err)
	}
	if err := os.Remove(snapshots[0]); err != nil {
		t.Fatal(err)
	}
	w = get(http.StatusInternalServerError)
	if !strings.Contains(w.Body.String(), "configuration data or storage check failed") ||
		strings.Contains(w.Body.String(), filepath.Base(snapshots[0])) {
		t.Fatalf("missing snapshot diagnostic: %s", w.Body)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	w = get(http.StatusInternalServerError)
	if !strings.Contains(w.Body.String(), "configuration file or directory is missing") ||
		strings.Contains(w.Body.String(), filepath.Dir(path)) {
		t.Fatalf("missing root diagnostic: %s", w.Body)
	}
}
