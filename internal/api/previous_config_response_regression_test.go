package api

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/require"
)

type previousConfigResponseDaemon struct {
	Daemon
	previous *model.Config
	err      error
}

func (d previousConfigResponseDaemon) PreviousConfig() (*model.Config, error) {
	return d.previous, d.err
}

func (previousConfigResponseDaemon) Config() *model.Config {
	return &model.Config{LAN: model.LAN{Interface: "live-lan"}, Revision: "live-revision"}
}

func TestPreviousConfigResponseRegression(t *testing.T) {
	for _, tc := range []struct {
		name    string
		backend Daemon
		status  int
		message string
	}{
		{
			name: "saved_draft",
			backend: previousConfigResponseDaemon{previous: &model.Config{
				SchemaVersion: 1, LAN: model.LAN{Interface: "saved-lan"}, Revision: "saved-revision",
			}},
			status: http.StatusOK,
		},
		{
			name: "unavailable_in_demo", backend: struct{ Daemon }{},
			status: http.StatusNotFound, message: "Previous file is unavailable in demo",
		},
		{
			name:    "no_saved_draft",
			backend: previousConfigResponseDaemon{err: fmt.Errorf("fixture: %w", configstore.ErrNoPrevious)},
			status:  http.StatusNotFound, message: "No previous configuration",
		},
		{
			name:    "unreadable_saved_draft",
			backend: previousConfigResponseDaemon{err: &fs.PathError{Op: "open", Path: "/synthetic/backup.yaml", Err: fs.ErrPermission}},
			status:  http.StatusInternalServerError, message: "Previous configuration could not be read: permission denied",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := Server{D: tc.backend}
			r := httptest.NewRequest(http.MethodGet, "/api/config/previous", nil)
			w := httptest.NewRecorder()
			s.previousConfig(w, r)

			require.Equal(t, tc.status, w.Code, "previous config body %s", w.Body)
			require.Equal(t, "no-store", w.Header().Get("Cache-Control"), "previous config body %s", w.Body)
			if tc.message != "" {
				var got map[string]string
				require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got), "previous config error body %s", w.Body)
				require.Equal(t, map[string]string{"error": tc.message}, got, "previous config error without raw error details: %s", w.Body)
				return
			}

			var got model.Config
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got), "previous config body %s", w.Body)
			require.Equal(t, 1, got.SchemaVersion, "previous config body %s", w.Body)
			require.Equal(t, "saved-lan", got.LAN.Interface, "previous config body %s", w.Body)
			require.Equal(t, "saved-revision", got.Revision, "previous config body %s", w.Body)
		})
	}
}
