package api

import (
	"context"
	"net/http"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/runtime/support"
)

// supportBundle streams sanitized records through a bounded set of ZIP members.
func (s *Server) supportBundle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.supportBusy.CompareAndSwap(false, true) {
		writeError(w, http.StatusServiceUnavailable, "another diagnostic archive is being generated")
		return
	}
	defer s.supportBusy.Store(false)
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	deadline, _ := ctx.Deadline()
	_ = http.NewResponseController(w).SetWriteDeadline(deadline)

	cfg := s.D.Config()
	if cfg == nil {
		writeError(w, http.StatusServiceUnavailable, "configuration unavailable")
		return
	}
	st := s.D.Status(ctx)
	now := time.Now().UTC().Truncate(time.Second)
	installedRelease := s.Updates.Status().Current
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", `attachment; filename="keenproxy-diagnostics-`+now.Format("20060102-150405")+`.zip"`)
	if err := support.WriteBundle(ctx, w, support.BundleInput{
		Config:           cfg,
		Status:           st,
		Build:            runningBuild,
		InstalledRelease: installedRelease,
		GeneratedAt:      now,
		Journals:         s.D.Journal,
	}); err != nil {
		// An incomplete archive must not look like a successful download.
		if s.Log != nil {
			s.Log.Warn("diagnostic archive interrupted", "err", err)
		}
		panic(http.ErrAbortHandler)
	}
}
