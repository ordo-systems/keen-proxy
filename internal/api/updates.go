package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"

	"github.com/ordo-systems/keen-proxy/internal/runtime/update"
)

var browserOrigin = http.NewCrossOriginProtection()

// demoUpdater provides synthetic update state and build identity for offline demo daemons.
type demoUpdater interface {
	DemoBuildIdentity(releaseVersion string) (version, variant, arch, revision string, dirty bool)
	DemoUpdateStatus(releaseVersion string) update.Status
	DemoUpdateCheck(releaseVersion string) update.Status
	DemoUpdateSave(releaseVersion string, prefs update.Preferences) error
	DemoUpdateInstall(releaseVersion, target string, rollback bool, migrate *bool) error
}

type demoUpdateResponse struct {
	update.Status
	Demo bool `json:"demo,omitempty"`
}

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

func (s *Server) updateStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.Updates == nil {
		if u, ok := s.D.(demoUpdater); ok {
			writeJSON(w, http.StatusOK, demoUpdateResponse{Status: u.DemoUpdateStatus(releaseVersion), Demo: true})
			return
		}
	}
	writeJSON(w, http.StatusOK, s.Updates.Status())
}

func (s *Server) checkUpdates(w http.ResponseWriter, r *http.Request) {
	if s.Updates == nil {
		if u, ok := s.D.(demoUpdater); ok {
			writeJSON(w, http.StatusOK, demoUpdateResponse{Status: u.DemoUpdateCheck(releaseVersion), Demo: true})
			return
		}
	}
	s.Updates.Check(r.Context(), true)
	s.updateStatus(w, r)
}

func parseMigrationChoice(raw json.RawMessage) (*bool, bool) {
	switch {
	case raw == nil:
		return nil, true
	case bytes.Equal(raw, []byte("true")):
		value := true
		return &value, true
	case bytes.Equal(raw, []byte("false")):
		value := false
		return &value, true
	default:
		return nil, false
	}
}

func (s *Server) updatePreferences(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled          bool            `json:"enabled"`
		Time             string          `json:"time"`
		MigrateToPackage json.RawMessage `json:"migrate_to_package"`
	}
	if !readUpdateJSON(w, r, &req) {
		return
	}
	migrate, ok := parseMigrationChoice(req.MigrateToPackage)
	if !ok {
		writeError(w, http.StatusBadRequest, "migrate_to_package must be a boolean")
		return
	}
	p := update.Preferences{Enabled: req.Enabled, Time: req.Time, MigrateToPackage: migrate}
	if s.Updates == nil {
		if u, ok := s.D.(demoUpdater); ok {
			if err := u.DemoUpdateSave(releaseVersion, p); err != nil {
				s.updateError(w, err)
				return
			}
			s.updateStatus(w, r)
			return
		}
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
	migrate, ok := parseMigrationChoice(req.MigrateToPackage)
	if !ok {
		writeError(w, http.StatusBadRequest, "migrate_to_package must be a boolean")
		return
	}
	if req.Rollback && migrate != nil && *migrate {
		writeError(w, http.StatusBadRequest, "package migration cannot be combined with rollback")
		return
	}
	if s.Updates == nil {
		if u, ok := s.D.(demoUpdater); ok {
			if err := u.DemoUpdateInstall(releaseVersion, req.Target, req.Rollback, migrate); err != nil {
				s.updateError(w, err)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			writeJSON(w, http.StatusAccepted, demoUpdateResponse{Status: u.DemoUpdateStatus(releaseVersion), Demo: true})
			return
		}
	}
	var err error
	if migrate == nil {
		err = s.Updates.Start(req.Target, req.Rollback)
	} else {
		err = s.Updates.Install(req.Target, req.Rollback, migrate)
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
	var statusErr interface {
		error
		HTTPStatus() int
	}
	if errors.As(err, &statusErr) {
		writeError(w, statusErr.HTTPStatus(), statusErr.Error())
		return
	}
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
