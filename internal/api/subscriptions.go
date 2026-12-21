package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/protocols/links"
	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription"
	"github.com/ordo-systems/keen-proxy/internal/protocols/trusttunnel"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
)

// parseLink returns connection-link metadata for the creation wizard.
func (s *Server) parseLink(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Link string `json:"link"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	link := strings.TrimSpace(req.Link)
	if strings.HasPrefix(link, "tt://") {
		outbound, tlvName, err := trusttunnel.ParseOutboundWithName(link)
		if err != nil {
			writeError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		name := links.Name(link)
		if name == "" {
			name = tlvName
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"type": model.ConnLink, "name": name, "protocol": "trusttunnel",
			"server": outbound["server"], "port": outbound["server_port"], "tls": outbound["tls"] != nil,
		})
		return
	}
	o, err := links.Parse(link)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"type": model.ConnLink, "name": links.Name(link), "protocol": o["type"],
		"server": o["server"], "port": o["server_port"], "tls": o["tls"] != nil, "transport": o["transport"],
	})
}

// subscriptionPreview downloads and parses a feed without touching the draft,
// so the creation dialog can show what a subscription URL contains.
func (s *Server) subscriptionPreview(w http.ResponseWriter, r *http.Request) {
	if !requireBrowserJSON(w, r) {
		return
	}
	var req struct {
		URL       string `json:"url"`
		SendHWID  bool   `json:"send_hwid"`
		UserAgent string `json:"user_agent"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	policy := subscription.PublicOnly
	if s.tokenOK(r) {
		policy = subscription.AllowLocalLiteral
	} else if req.SendHWID {
		writeError(w, http.StatusForbidden, "token authentication is required to send the installation ID in a preview")
		return
	}
	userAgent, err := model.NormalizeSubscriptionUserAgent(req.UserAgent)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	url := strings.TrimSpace(req.URL)
	body, userinfo, err := s.D.FetchSubscription(r.Context(), url, req.SendHWID, userAgent, policy)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	servers, err := subscription.Parse(body)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	out := make([]map[string]any, 0, len(servers))
	previewCfg := &model.Config{Subscriptions: []model.Subscription{{ID: "preview", URL: url, Mode: model.SubscriptionAuto}}}
	for i, srv := range servers {
		o, err := srv.ParseOutbound()
		if err != nil {
			continue
		}
		typ := model.ConnLink
		if srv.Link == "" {
			typ = model.ConnSingBox
		}
		cn := model.Connection{ID: fmt.Sprintf("preview-%d", i), Name: srv.Name, Type: typ, Link: srv.Link, Outbound: srv.Outbound, Subscription: "preview"}
		previewCfg.Connections = append(previewCfg.Connections, cn)
		out = append(out, map[string]any{
			"name": srv.Name, "type": typ, "protocol": o["type"],
			"server": o["server"], "port": o["server_port"],
		})
	}
	// Preview and refresh share one validator: a feed the active build cannot
	// activate (a lite core has no VMess constructor) is rejected here too.
	if err := validateEngineProfiles(r.Context(), previewCfg); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"servers": out, "userinfo": userinfo})
}

// subscriptionRefresh triggers an immediate feed download for one subscription.
func (s *Server) subscriptionRefresh(w http.ResponseWriter, r *http.Request) {
	if !requireBrowserJSON(w, r) {
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	ctx = withPanelActor(ctx, r)
	if err := s.D.RefreshSubscription(ctx, strings.TrimSpace(req.ID)); err != nil {
		if errors.Is(err, daemon.ErrStaleRevision) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// subscriptionApply applies the staged feed without re-downloading it. Both
// the displayed configuration and pending list must still be current.
func (s *Server) subscriptionApply(w http.ResponseWriter, r *http.Request) {
	if !requireBrowserJSON(w, r) {
		return
	}
	var req struct {
		ID              string `json:"id"`
		ConfigRevision  string `json:"config_revision"`
		PendingRevision string `json:"pending_revision"`
	}
	if err := decodeJSONRequest(w, r, 8<<10, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	if req.ConfigRevision == "" || req.PendingRevision == "" {
		writeError(w, http.StatusConflict, "config_revision and pending_revision are required; reload the panel and review the current update")
		return
	}
	ctx := withPanelActor(r.Context(), r)
	if err := s.D.ApplyPendingSubscription(ctx, strings.TrimSpace(req.ID), req.ConfigRevision, req.PendingRevision); err != nil {
		if errors.Is(err, daemon.ErrStaleRevision) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
