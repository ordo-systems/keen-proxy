package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/ordo-systems/keen-proxy/internal/runtime/update"
)

type entwarePackagesResponse struct {
	update.EntwarePrereqs
	// TokenRequired indicates that the browser has no authenticated session cookie.
	TokenRequired bool `json:"token_required"`
}

func (s *Server) entwarePackages(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	status := s.Updates.EntwarePrereqs(r.Context())
	writeJSON(w, http.StatusOK, entwarePackagesResponse{
		EntwarePrereqs: status,
		TokenRequired:  !s.tokenCookieOK(r),
	})
}

func (s *Server) installEntwarePackages(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.tokenOK(r) {
		writeError(w, http.StatusForbidden, "panel token required to install Entware packages")
		return
	}
	if err := browserOrigin.Check(r); err != nil {
		writeError(w, http.StatusForbidden, "cross-origin Entware package action denied")
		return
	}
	if s.Updates == nil {
		writeError(w, http.StatusConflict, update.ErrEntwarePrereqsUnavailable.Error())
		return
	}
	// Detach from request cancellation so a browser disconnect cannot interrupt
	// opkg mid-unpack; InstallEntwarePrereqs enforces per-phase opkg timeouts.
	status, err := s.Updates.InstallEntwarePrereqs(context.WithoutCancel(r.Context()))
	if err != nil {
		switch {
		case errors.Is(err, update.ErrBusy):
			writeError(w, http.StatusConflict, err.Error())
		case errors.Is(err, update.ErrEntwarePrereqsUnavailable):
			writeError(w, http.StatusConflict, err.Error())
		default:
			writeError(w, http.StatusUnprocessableEntity, err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, entwarePackagesResponse{
		EntwarePrereqs: status,
		TokenRequired:  !s.tokenCookieOK(r),
	})
}
