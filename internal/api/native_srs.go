package api

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/daemon"
	"github.com/ordo-systems/keen-proxy/internal/resourceexchange"
)

// Native rule sets are optional since the demo has no filesystem or remote fetch.
type nativeSRSDaemon interface {
	StageNativeSRS(context.Context, []byte) (string, error)
	FetchNativeSRS(context.Context, string) (string, error)
	NativeSRSStatuses() []daemon.NativeSRSStatus
	RefreshNativeSRS(context.Context, string) error
	OpenNativeSRS(string) (*os.File, error)
}

func (s *Server) nativeSRSManagement(h func(nativeSRSDaemon, http.ResponseWriter, *http.Request)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !s.tokenOK(r) {
			if _, trusted := s.trustedNet(r); trusted {
				closeUnreadResourceRequest(w, r)
				writeJSON(w, http.StatusForbidden, map[string]string{
					"error": "panel token required to manage native SRS rule sets", "code": "panel_token_required",
				})
				return
			}
			rejectResourceRequest(w, r, http.StatusUnauthorized, "token login required")
			return
		}
		setFileConversionDeadlines(w)
		if r.Method == http.MethodPost && !requireSessionOrigin(w, r) {
			return
		}
		d, ok := s.D.(nativeSRSDaemon)
		if !ok {
			rejectResourceRequest(w, r, http.StatusNotImplemented, "native SRS rule sets are unavailable")
			return
		}
		h(d, w, r)
	}
}

func (s *Server) nativeSRSStatuses(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var statuses []daemon.NativeSRSStatus
	if d, ok := s.D.(nativeSRSDaemon); ok {
		statuses = d.NativeSRSStatuses()
	}
	if statuses == nil {
		statuses = []daemon.NativeSRSStatus{}
	}
	writeJSON(w, http.StatusOK, statuses)
}

// Stage bytes before the draft references them; the endpoint never applies a config.
func (s *Server) stageNativeSRS(d nativeSRSDaemon, w http.ResponseWriter, r *http.Request) {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/octet-stream" && media != "application/json" {
		rejectResourceRequest(w, r, http.StatusUnsupportedMediaType, "expected application/octet-stream or application/json")
		return
	}
	limit := int64(resourceexchange.MaxNativeSRSBytes)
	if media == "application/json" {
		limit = 8 << 10
	}
	if r.ContentLength > limit {
		rejectResourceRequest(w, r, http.StatusRequestEntityTooLarge, resourceRequestTooLarge)
		return
	}
	if !s.resourceBusy.CompareAndSwap(false, true) {
		rejectResourceRequest(w, r, http.StatusServiceUnavailable, "another file conversion is in progress")
		return
	}
	defer s.resourceBusy.Store(false)

	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	var digest string
	if media == "application/json" {
		var req struct {
			URL string `json:"url"`
		}
		if err := decodeJSONRequest(w, r, limit, &req); err != nil {
			resourceBodyError(w, err, "expected a JSON object with a URL")
			return
		}
		req.URL = strings.TrimSpace(req.URL)
		if req.URL == "" {
			writeError(w, http.StatusBadRequest, "native SRS URL is required")
			return
		}
		digest, err = d.FetchNativeSRS(ctx, req.URL)
	} else {
		data, readErr := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
		if readErr != nil {
			resourceBodyError(w, readErr, "could not read native SRS upload")
			return
		}
		digest, err = d.StageNativeSRS(ctx, data)
	}
	if err != nil {
		writeNativeSRSError(w, err, "could not stage native SRS file")
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Digest string `json:"digest"`
	}{digest})
}

func refreshNativeSRS(d nativeSRSDaemon, w http.ResponseWriter, r *http.Request) {
	var first [1]byte
	if r.ContentLength != 0 {
		if r.ContentLength > 0 {
			rejectResourceRequest(w, r, http.StatusBadRequest, "expected an empty refresh request")
			return
		}
		if _, err := io.ReadFull(r.Body, first[:]); err != io.EOF {
			rejectResourceRequest(w, r, http.StatusBadRequest, "expected an empty refresh request")
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	ctx = daemon.WithActor(ctx, daemon.Actor{Who: "user", From: clientIP(r)})
	if err := d.RefreshNativeSRS(ctx, r.PathValue("id")); err != nil && !errors.Is(err, daemon.ErrConfigNotSaved) {
		writeNativeSRSError(w, err, "could not refresh native SRS rule set")
		return
	}
	// The status endpoint distinguishes pending, active, and active but unsaved.
	w.WriteHeader(http.StatusNoContent)
}

// Download the integrity-checked bytes without exposing a storage path or a partial range.
func downloadNativeSRS(d nativeSRSDaemon, w http.ResponseWriter, r *http.Request) {
	digest := r.PathValue("digest")
	if len(digest) != 2*sha256.Size || strings.Trim(digest, "0123456789abcdef") != "" {
		writeError(w, http.StatusNotFound, daemon.ErrNativeSRSMissing.Error())
		return
	}
	const failed = "could not read native SRS backup"
	file, err := d.OpenNativeSRS(digest)
	if err != nil {
		writeNativeSRSError(w, err, failed)
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > resourceexchange.MaxNativeSRSBytes {
		writeError(w, http.StatusInternalServerError, failed)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", `attachment; filename="`+digest+`.srs"`)
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		if _, err := io.CopyN(w, file, info.Size()); err != nil {
			panic(http.ErrAbortHandler)
		}
	}
}

// Only the typed diagnostics and fixed sentinel texts may cross the API boundary.
func writeNativeSRSError(w http.ResponseWriter, err error, fallback string) {
	var diagnostic daemon.NativeSRSDiagnostic
	var tagUnavailable *resourceexchange.GeoSiteTagUnavailableError
	switch {
	case errors.Is(err, daemon.ErrNativeSRSUnknown):
		writeError(w, http.StatusNotFound, daemon.ErrNativeSRSUnknown.Error())
	case errors.Is(err, daemon.ErrNativeSRSMissing):
		writeError(w, http.StatusNotFound, daemon.ErrNativeSRSMissing.Error())
	case errors.Is(err, daemon.ErrNativeSRSBusy):
		writeError(w, http.StatusConflict, daemon.ErrNativeSRSBusy.Error())
	case errors.Is(err, daemon.ErrNativeSRSActivationBlocked):
		writeError(w, http.StatusConflict, daemon.ErrNativeSRSActivationBlocked.Error())
	case errors.Is(err, daemon.ErrConfigStarting):
		writeError(w, http.StatusServiceUnavailable, daemon.ErrConfigStarting.Error())
	case errors.Is(err, context.DeadlineExceeded):
		writeError(w, http.StatusGatewayTimeout, "native SRS operation timed out")
	case errors.As(err, &diagnostic):
		writeError(w, http.StatusUnprocessableEntity, diagnostic.Error())
	case errors.As(err, &tagUnavailable):
		writeError(w, http.StatusUnprocessableEntity, tagUnavailable.Error())
	default:
		writeError(w, http.StatusInternalServerError, fallback)
	}
}
