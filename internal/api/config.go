package api

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
)

func (s *Server) getConfig(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	cfg := s.D.Config()
	if cfg == nil {
		writeError(w, http.StatusServiceUnavailable, "daemon is still starting")
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

// decodeConfig parses a size-bounded JSON configuration and applies model defaults.
func decodeConfig(w http.ResponseWriter, r *http.Request) (*model.Config, error) {
	var cfg *model.Config
	if err := decodeJSONRequest(w, r, daemon.MaxConfigJSONBytes, &cfg); err != nil {
		return nil, err
	}
	if cfg == nil {
		return nil, errors.New("configuration must be a JSON object")
	}
	cfg.Defaults()
	return cfg, nil
}

// validateConfig checks model and engine profile constraints without applying changes.
func (s *Server) validateConfig(w http.ResponseWriter, r *http.Request) {
	if !requireBrowserJSON(w, r) {
		return
	}
	cfg, err := decodeConfig(w, r)
	current := sync.OnceValue(s.D.Config)
	if err == nil && !s.tokenOK(r) {
		// Engine validation constructs raw profiles, which can read local files.
		err = daemon.CheckProfileAccess(daemon.RestrictPanelAccess(r.Context()), current(), cfg)
	}
	if errors.Is(err, daemon.ErrPanelAccess) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error(), "code": "panel_token_required"})
		return
	}
	if err == nil {
		err = cfg.ValidateDraftAgainst(current)
	}
	if err == nil {
		err = daemon.ValidateDirectSources(cfg, s.D.DirectSources)
	}
	if err == nil {
		err = s.validateDNSRouterVPN(cfg)
	}
	if err == nil {
		err = validateEngineProfiles(r.Context(), cfg)
	}
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// putConfig validates and applies the complete configuration through the daemon.
func (s *Server) putConfig(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	cfg, err := decodeConfig(w, r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid configuration: "+err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	ctx = withPanelActor(ctx, r)
	tokenOK := s.tokenOK(r)
	if !tokenOK {
		ctx = daemon.RestrictPanelAccess(ctx)
	}
	if err := s.D.Apply(ctx, cfg); err != nil {
		if errors.Is(err, daemon.ErrConfigStarting) {
			writeError(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		if errors.Is(err, daemon.ErrStaleConfig) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		if errors.Is(err, daemon.ErrPanelAccess) {
			// The code lets the panel ask for the token only when it can help;
			// other 403 responses, such as the address guard, cannot be fixed by it.
			writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error(), "code": "panel_token_required"})
			return
		}
		if errors.Is(err, daemon.ErrNativeSRSMissing) {
			writeError(w, http.StatusUnprocessableEntity, daemon.ErrNativeSRSMissing.Error())
			return
		}
		if !errors.Is(err, daemon.ErrConfigNotSaved) {
			msg := err.Error()
			var rollback *daemon.ApplyRollbackError
			if errors.As(err, &rollback) {
				msg = rollback.Error()
			} else if !tokenOK && errors.Is(err, daemon.ErrEngineApply) {
				// Engine construction errors can echo bytes of local files referenced
				// by saved raw profiles. Validation and compile reasons stay visible.
				msg = "configuration could not be applied"
			}
			writeError(w, http.StatusUnprocessableEntity, msg)
			return
		}
		// The configuration is live; /api/status reports the pending save.
	}
	// Return the snapshot this PUT committed (Apply stamped its revision), not
	// a fresh Config() read: a background rotation committing between Apply and
	// a second read would hand the panel a newer revision over older data.
	writeJSON(w, http.StatusOK, cfg)
}
