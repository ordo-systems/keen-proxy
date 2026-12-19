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

			if w.Code != tc.status || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("previous config = status %d, Cache-Control %q, body %s; want status %d and no-store", w.Code, w.Header().Get("Cache-Control"), w.Body, tc.status)
			}
			if tc.message != "" {
				var got map[string]string
				if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || len(got) != 1 || got["error"] != tc.message {
					t.Fatalf("previous config error = %s (decode: %v); want %q without raw error details", w.Body, err, tc.message)
				}
				return
			}

			var got model.Config
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got.SchemaVersion != 1 ||
				got.LAN.Interface != "saved-lan" || got.Revision != "saved-revision" {
				t.Fatalf("previous config body = %s (decode: %v); want saved-lan and saved-revision at version 1", w.Body, err)
			}
		})
	}
}
