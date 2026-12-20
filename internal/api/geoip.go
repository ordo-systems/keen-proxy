package api

import (
	"context"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
)

// geoResponse lists database states; Demo marks synthetic data without downloads.
type geoResponse struct {
	Demo      bool                     `json:"demo,omitempty"`
	Databases []daemon.GeoDatabaseInfo `json:"databases"`
	Error     string                   `json:"error,omitempty"`
}

func (s *Server) geoDatabases(w http.ResponseWriter, r *http.Request) {
	if d, ok := s.geoPort(w); ok {
		writeJSON(w, 200, geoResponse{Demo: s.isDemo(), Databases: d.GeoDatabases()})
	}
}

// updateGeo downloads one applied database (even a disabled one) or all
// enabled databases. Download errors are returned with the updated states.
func (s *Server) updateGeo(w http.ResponseWriter, r *http.Request) {
	if !requireBrowserJSON(w, r) {
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := decodeFeatureRequest(w, r, &req); err != nil {
		writeError(w, 400, err.Error())
		return
	}
	d, ok := s.geoPort(w)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	res := geoResponse{Demo: s.isDemo()}
	if err := d.UpdateGeo(ctx, req.ID); err != nil {
		res.Error = err.Error()
	}
	res.Databases = d.GeoDatabases()
	writeJSON(w, 200, res)
}

// lookupGeo tests an address against the enabled databases, or one database by ID.
func (s *Server) lookupGeo(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IP string `json:"ip"`
		ID string `json:"id"`
	}
	if err := decodeFeatureRequest(w, r, &req); err != nil {
		writeError(w, 400, err.Error())
		return
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(req.IP))
	if err != nil || ip.Zone() != "" {
		writeError(w, 400, "an IPv4 or IPv6 address is required")
		return
	}
	d, ok := s.geoPort(w)
	if !ok {
		return
	}
	res, err := d.LookupGeo(ip, req.ID)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, res)
}
