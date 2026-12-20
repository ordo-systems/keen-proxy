package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/stretchr/testify/require"
)

func TestPreviousConfigStorage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	s := &Server{D: daemon.New(daemon.Options{ConfigPath: path}), Token: "secret"}
	h := s.Handler()
	get := func(want int) *httptest.ResponseRecorder {
		t.Helper()
		w := do(t, h, http.MethodGet, "/api/config/previous", "", s.Token, lan)
		require.Equal(t, want, w.Code, "previous: %s", w.Body)
		require.Equal(t, "no-store", w.Header().Get("Cache-Control"), "previous: %s", w.Body)
		return w
	}

	cfg, err := model.Parse([]byte("groups: [{name: Before, target: direct, entries: [before.example.org]}]\n"))
	require.NoError(t, err)
	require.NoError(t, configstore.Save(path, cfg))
	get(http.StatusNotFound)

	cfg.Groups[0].Name = "Current"
	require.NoError(t, configstore.Save(path, cfg))
	w := get(http.StatusOK)
	var saved model.Config
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &saved))
	require.Len(t, saved.Groups, 1, "previous revision: %+v", saved.Groups)
	require.Equal(t, "Before", saved.Groups[0].Name, "previous revision: %+v", saved.Groups)

	snapshots, err := filepath.Glob(filepath.Join(path+".store", "snapshot-*.yaml"))
	require.NoError(t, err)
	require.Len(t, snapshots, 1, "expected one referenced snapshot: %v", snapshots)
	require.NoError(t, os.Remove(snapshots[0]))
	w = get(http.StatusInternalServerError)
	require.Contains(t, w.Body.String(), "configuration data or storage check failed", "missing snapshot diagnostic")
	require.NotContains(t, w.Body.String(), filepath.Base(snapshots[0]), "missing snapshot diagnostic")
	require.NoError(t, os.Remove(path))
	w = get(http.StatusInternalServerError)
	require.Contains(t, w.Body.String(), "configuration file or directory is missing", "missing root diagnostic")
	require.NotContains(t, w.Body.String(), filepath.Dir(path), "missing root diagnostic")
}
