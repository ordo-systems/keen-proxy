package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/catalog"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/ordo-systems/keen-proxy/internal/domain/filterlist"
	"github.com/ordo-systems/keen-proxy/internal/domain/geoip"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

// Preset preview wraps the draft with the selected preset and routing target.
const maxPresetPreviewBytes = daemon.MaxConfigJSONBytes + (64 << 10)

func (s *Server) catalog(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"presets": catalog.Presets, "dns": catalog.DNS, "filters": catalog.Filters, "geoip": geoip.Builtins})
}

// presetPreview updates the request's draft and returns its entry diff without applying it.
func (s *Server) presetPreview(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Config          *model.Config `json:"config"`
		ID              string        `json:"id"`
		Target          string        `json:"target"`
		Index           *int          `json:"index"`
		IncludePrefixes bool          `json:"include_prefixes"` // Deprecated: accepted but ignored.
	}
	if err := decodeJSONRequest(w, r, maxPresetPreviewBytes, &req); err != nil || req.Config == nil {
		writeError(w, 400, "config and id required")
		return
	}
	p, ok := catalog.Find(req.ID)
	if !ok {
		writeError(w, 400, "unknown preset")
		return
	}
	c := req.Config
	index := len(c.Groups)
	if req.Index == nil {
		c.Groups = append(c.Groups, model.Group{Name: p.Name, Target: req.Target})
	} else {
		index = *req.Index
		if err := validatePresetPreviewGroup(c.Groups, index, req.ID); err != nil {
			writeError(w, 400, err.Error())
			return
		}
	}
	g, diff := catalog.Update(c.Groups[index], p)
	c.Groups[index] = g
	c.Defaults()
	if err := c.Validate(); err != nil {
		writeError(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"config": c, "diff": diff})
}

// validatePresetPreviewGroup allows indexed previews only for the owning preset.
func validatePresetPreviewGroup(groups []model.Group, index int, id string) error {
	if index < 0 || index >= len(groups) {
		return errors.New("group index out of range")
	}
	if p := groups[index].Preset; p == nil || p.ID != id {
		return errors.New("different group preset")
	}
	return nil
}

// featureDaemon exposes optional DNS probes and runtime blocklist management.
type featureDaemon interface {
	DNSInfo() daemon.DNSInfo
	FilterStatus() []filterlist.State
	RefreshFilters(context.Context) error
	CheckDNS(context.Context, *model.Config) (daemon.DNSCheck, error)
}

// scopeFeatureDaemon exposes a bounded, read-only OpenWrt capability probe.
// Older daemons and the demo do not implement it, so the field stays absent.
type scopeFeatureDaemon interface {
	OpenWrtScopeCapability(context.Context) (available, retryable bool)
}

func (s *Server) features(w http.ResponseWriter, r *http.Request) {
	if d, ok := s.D.(featureDaemon); ok {
		out := map[string]any{"dns": d.DNSInfo(), "filters": d.FilterStatus()}
		// Monitor polls DNS/filter status; only the network settings request
		// needs the external platform probe.
		if r.URL.Query().Get("openwrt_scope") == "1" {
			if p, ok := s.D.(scopeFeatureDaemon); ok {
				available, retryable := p.OpenWrtScopeCapability(r.Context())
				if available {
					out["openwrt_scope_available"] = true
				} else if retryable {
					out["openwrt_scope_probe_failed"] = true
				}
			}
		}
		writeJSON(w, 200, out)
		return
	}
	writeJSON(w, 200, map[string]any{"demo": true, "dns": daemon.DNSInfo{}, "filters": []filterlist.State{}})
}

// refreshFilters bounds applied-source downloads to two minutes and returns updated states.
// Demo implementations return a labeled response without network activity.
func (s *Server) refreshFilters(w http.ResponseWriter, r *http.Request) {
	d, ok := s.D.(featureDaemon)
	if !ok {
		writeJSON(w, 200, map[string]any{"demo": true, "message": "Demo: list downloads are disabled"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	if err := d.RefreshFilters(ctx); err != nil {
		writeError(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, d.FilterStatus())
}

// checkDNS authorizes an unsaved DNS policy before it may issue a probe.
func (s *Server) checkDNS(w http.ResponseWriter, r *http.Request) {
	if !requireBrowserJSON(w, r) {
		return
	}
	var c model.Config
	if err := decodeJSONRequest(w, r, daemon.MaxConfigJSONBytes, &c); err != nil {
		writeError(w, 400, err.Error())
		return
	}
	c.Defaults()
	if err := c.Validate(); err != nil {
		writeError(w, 400, err.Error())
		return
	}
	ctx := r.Context()
	hasToken := s.tokenOK(r)
	if !hasToken {
		ctx = daemon.RestrictPanelAccess(ctx)
	}
	var current *model.Config
	if !hasToken || c.DNS.Route == "connection" {
		current = s.D.Config()
	}
	if err := daemon.CheckDNSProbeAccess(ctx, current, &c); err != nil {
		writeDNSCheckError(w, err)
		return
	}
	d, ok := s.D.(interface {
		CheckDNS(context.Context, *model.Config) (daemon.DNSCheck, error)
	})
	if !ok {
		writeJSON(w, 200, daemon.DNSCheck{Demo: true, Route: "demo", Error: "Demo: network requests are disabled"})
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	result, err := d.CheckDNS(ctx, &c)
	if err != nil {
		writeDNSCheckError(w, err)
		return
	}
	writeJSON(w, 200, result)
}

func writeDNSCheckError(w http.ResponseWriter, err error) {
	if errors.Is(err, daemon.ErrPanelAccess) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error(), "code": "panel_token_required"})
		return
	}
	writeError(w, http.StatusBadRequest, err.Error())
}
