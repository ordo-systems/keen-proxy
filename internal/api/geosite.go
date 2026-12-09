package api

import (
	"context"
	"net/http"
	"strings"
	"time"
)

type geoSiteDaemon interface {
	PreviewGeoSite(context.Context, string) ([]string, error)
	StageGeoSite(context.Context, string, []string) (string, error)
}

// geoSite previews an external database or stages selected tags for the draft.
func (s *Server) geoSite(d nativeSRSDaemon, w http.ResponseWriter, r *http.Request) {
	source, ok := d.(geoSiteDaemon)
	if !ok {
		rejectResourceRequest(w, r, http.StatusNotImplemented, "GeoSite is unavailable")
		return
	}
	if !s.resourceBusy.CompareAndSwap(false, true) {
		rejectResourceRequest(w, r, http.StatusServiceUnavailable, "another file conversion is in progress")
		return
	}
	defer s.resourceBusy.Store(false)
	var req struct {
		URL  string   `json:"url"`
		Tags []string `json:"tags"`
	}
	if err := decodeJSONRequest(w, r, 8<<10, &req); err != nil {
		resourceBodyError(w, err, "expected a JSON object with a GeoSite URL")
		return
	}
	req.URL = strings.TrimSpace(req.URL)
	if req.URL == "" {
		writeError(w, http.StatusBadRequest, "GeoSite URL is required")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	if req.Tags == nil {
		tags, err := source.PreviewGeoSite(ctx, req.URL)
		if err != nil {
			writeNativeSRSError(w, err, "could not read GeoSite catalog")
			return
		}
		writeJSON(w, http.StatusOK, map[string][]string{"tags": tags})
		return
	}
	digest, err := source.StageGeoSite(ctx, req.URL, req.Tags)
	if err != nil {
		writeNativeSRSError(w, err, "could not stage GeoSite categories")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"digest": digest})
}
