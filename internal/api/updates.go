package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"

	"github.com/ordo-systems/keen-proxy/internal/update"
)

var browserOrigin = http.NewCrossOriginProtection()

// updateRoutes separates release discovery from operations that can replace the binary.
func (s *Server) updateRoutes(mux *http.ServeMux) {
	mux.Handle("GET /api/updates", s.auth(s.updateStatus))
	mux.Handle("POST /api/updates/check", s.auth(s.checkUpdates))
	mux.Handle("PUT /api/updates/preferences", s.updateAuthorization(s.updatePreferences))
	mux.Handle("POST /api/updates/install", s.updateAuthorization(s.installUpdate))
}

func (s *Server) updateAuthorization(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.tokenOK(r) {
			writeError(w, http.StatusForbidden, "panel token required to manage updates")
			return
		}
		if err := browserOrigin.Check(r); err != nil {
			writeError(w, http.StatusForbidden, "cross-origin update request denied")
			return
		}
		h(w, r)
	}
}

func (s *Server) updateStatus(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, s.Updates.Status())
}

func (s *Server) checkUpdates(w http.ResponseWriter, r *http.Request) {
	s.Updates.Check(r.Context(), true)
	s.updateStatus(w, r)
}

func (s *Server) updatePreferences(w http.ResponseWriter, r *http.Request) {
	var p update.Preferences
	if !readUpdateJSON(w, r, &p) {
		return
	}
	if err := s.Updates.SetPreferences(p); err != nil {
		s.updateError(w, err)
		return
	}
	s.updateStatus(w, r)
}

func (s *Server) installUpdate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Target           string          `json:"target"`
		Rollback         bool            `json:"rollback"`
		MigrateToPackage json.RawMessage `json:"migrate_to_package"`
	}
	if !readUpdateJSON(w, r, &req) {
		return
	}
	var err error
	switch {
	case bytes.Equal(req.MigrateToPackage, []byte("true")):
		if req.Rollback {
			writeError(w, http.StatusBadRequest, "package migration cannot be combined with rollback")
			return
		}
		err = s.Updates.MigrateToPackage(req.Target)
	case req.MigrateToPackage == nil || bytes.Equal(req.MigrateToPackage, []byte("false")):
		err = s.Updates.Start(req.Target, req.Rollback)
	default:
		writeError(w, http.StatusBadRequest, "migrate_to_package must be a boolean")
		return
	}
	if err != nil {
		s.updateError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusAccepted, s.Updates.Status())
}

func readUpdateJSON(w http.ResponseWriter, r *http.Request, out any) bool {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "expected a JSON update request")
		return false
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil || d.Decode(new(any)) != io.EOF {
		writeError(w, http.StatusBadRequest, "invalid update request")
		return false
	}
	return true
}

func (s *Server) updateError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, update.ErrPreferences):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, update.ErrUnavailable), errors.Is(err, update.ErrTarget), errors.Is(err, update.ErrBusy),
		errors.Is(err, update.ErrPackageManaged), errors.Is(err, update.ErrMigrationUnavailable):
		writeError(w, http.StatusConflict, err.Error())
	default:
		if s.Log != nil {
			s.Log.Warn("could not manage KeenProxy update", "err", err)
		}
		writeError(w, http.StatusInternalServerError, "could not manage the update")
	}
}
