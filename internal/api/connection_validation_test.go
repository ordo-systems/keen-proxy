package api

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/demo"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConfigValidationAllowsStagedWireGuardRepair(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	const malformed = "malformed-saved-key"
	for _, id := range []string{"first", "second"} {
		d.cfg.Connections = append(d.cfg.Connections, model.Connection{
			ID: id, Type: model.ConnWireGuard,
			WireGuard: &model.WireGuard{
				PrivateKey: malformed,
				Address:    []string{"192.0.2.2/32"},
				Peer: model.WGPeer{
					Endpoint: "vpn.example.test:51820", PublicKey: key, AllowedIPs: []string{"0.0.0.0/0"},
				},
			},
		})
	}
	draft := d.cfg.Clone()
	draft.Connections[0].WireGuard.PrivateKey = key
	draft.Connections[1].Disabled = true
	validate := func(want int) string {
		t.Helper()
		raw, err := json.Marshal(draft)
		require.NoError(t, err)
		w := do(t, h, http.MethodPost, "/api/config/validate", string(raw), "secret", lan)
		require.Equal(t, want, w.Code, "validation response: %s", w.Body)
		return w.Body.String()
	}
	validate(http.StatusOK)
	draft.Connections[1].Disabled = false
	body := validate(http.StatusUnprocessableEntity)
	require.Contains(t, body, "private_key: must be a 32-byte key", "validation must identify the field without echoing the key")
	require.NotContains(t, body, malformed, "validation must identify the field without echoing the key")
	require.Nil(t, d.applied, "validation applied the draft")
}

func TestTLSRequiredLinkDraftValidationAndImport(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	const password = "fixture-link-password"
	const link = "anytls://" + password + "@vpn.example.test:443?security=none"
	cn := model.Connection{ID: "saved", Type: model.ConnLink, Link: link, Disabled: true}
	check := func(path, body string, want int) {
		t.Helper()
		w := do(t, h, http.MethodPost, path, body, "secret", lan)
		require.Equal(t, want, w.Code, "%s: %s", path, w.Body)
		if want >= 400 {
			require.Contains(t, w.Body.String(), "TLS is required", "%s did not safely identify the TLS problem: %s", path, w.Body)
			require.NotContains(t, w.Body.String(), password, "%s did not safely identify the TLS problem: %s", path, w.Body)
			require.NotContains(t, w.Body.String(), "vpn.example.test", "%s did not safely identify the TLS problem: %s", path, w.Body)
		}
	}
	validate := func(c model.Connection, want int) {
		t.Helper()
		raw, err := json.Marshal(model.Config{Connections: []model.Connection{c}})
		require.NoError(t, err)
		check("/api/config/validate", string(raw), want)
	}

	validate(cn, http.StatusUnprocessableEntity) // New disabled invalid link.
	d.cfg.Connections = []model.Connection{cn}
	validate(cn, http.StatusOK)
	changed := cn
	changed.Link += "#different"
	validate(changed, http.StatusUnprocessableEntity)
	changed = cn
	changed.ID = "copy"
	validate(changed, http.StatusUnprocessableEntity)
	changed = cn
	changed.Disabled = false
	validate(changed, http.StatusUnprocessableEntity)
	d.cfg.Connections[0].Disabled = false
	validate(cn, http.StatusOK) // The saved invalid link can be switched off.

	check("/api/links/parse", `{"link":"`+link+`"}`, http.StatusUnprocessableEntity)
	check("/api/config/import", `{"yaml":"connections: [{id: saved, type: link, disabled: true, link: '`+link+`'}]"}`, http.StatusBadRequest)
	require.Nil(t, d.applied, "validation or import applied the configuration")
}

func TestDemoDraftValidationAndApplyRejectZeroDNSPort(t *testing.T) {
	s, fake := newServer()
	fake.cfg.DNS.Upstreams = []string{"1.1.1.1", "udp://9.9.9.9:53"}
	d := demo.New(fake.cfg)
	s.D = d
	h := s.Handler()
	draft := d.Config()
	draft.DNS.Upstreams[1] = "udp://9.9.9.9:0"
	raw, err := json.Marshal(draft)
	require.NoError(t, err)
	for _, req := range []struct{ method, path string }{
		{http.MethodPost, "/api/config/validate"},
		{http.MethodPut, "/api/config"},
	} {
		w := do(t, h, req.method, req.path, string(raw), "secret", lan)
		assert.Equal(t, http.StatusUnprocessableEntity, w.Code, "%s %s: %s", req.method, req.path, w.Body)
		assert.Contains(t, w.Body.String(), "dns.upstreams[1]: port must be a number from 1 to 65535", "%s %s", req.method, req.path)
	}
	w := do(t, h, http.MethodGet, "/api/config", "", "secret", lan)
	var saved model.Config
	require.Equal(t, http.StatusOK, w.Code, "GET after rejected Apply: %s", w.Body)
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &saved), "GET after rejected Apply")
	require.Equal(t, []string{"1.1.1.1", "udp://9.9.9.9:53"}, saved.DNS.Upstreams, "GET after rejected Apply")
}

func TestConfigValidationRejectsInvalidEngineProfiles(t *testing.T) {
	for _, profile := range []model.Connection{
		{ID: "bad", Name: "bad", Type: model.ConnSingBox, Outbound: map[string]any{"type": "not-a-protocol"}},
		{ID: "bad", Name: "bad", Type: model.ConnSingBox, Outbound: map[string]any{"type": "vless", "server": "vpn.example.test", "server_port": 443, "uuid": "bad"}},
		{ID: "bad", Name: "bad", Type: model.ConnWireGuard, WireGuard: &model.WireGuard{PrivateKey: "bad", Address: []string{"10.1.0.2/32"}, Peer: model.WGPeer{Endpoint: "vpn.example.test:51820", PublicKey: "bad"}}},
	} {
		s, d := newServer()
		d.cfg.Connections = []model.Connection{profile}
		raw, _ := json.Marshal(d.cfg)
		w := do(t, s.Handler(), "POST", "/api/config/validate", string(raw), "secret", lan)
		require.Equal(t, http.StatusUnprocessableEntity, w.Code, "invalid profile accepted: %s / %s", profile.Type, w.Body.String())
	}
}

func TestConfigValidationWizardProtocols(t *testing.T) {
	for _, o := range []map[string]any{
		{"type": "vless", "server": "vpn.example.test", "server_port": 443, "uuid": "00000000-0000-4000-8000-000000000000", "tls": map[string]any{"enabled": true, "server_name": "cover.example.test", "utls": map[string]any{"enabled": true, "fingerprint": "chrome"}, "reality": map[string]any{"enabled": true, "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "short_id": "ab12"}}},
		{"type": "trojan", "server": "vpn.example.test", "server_port": 443, "password": "example", "tls": map[string]any{"enabled": true}},
		{"type": "hysteria2", "server": "vpn.example.test", "server_port": 443, "password": "example", "tls": map[string]any{"enabled": true}},
		{"type": "shadowsocks", "server": "vpn.example.test", "server_port": 443, "method": "aes-128-gcm", "password": "example"},
		{"type": "socks", "server": "vpn.example.test", "server_port": 1080, "version": "5"},
	} {
		protocol := o["type"].(string)
		t.Run(protocol, func(t *testing.T) {
			want := http.StatusOK
			if protocol == "hysteria2" && !testHasHysteria2 {
				want = http.StatusUnprocessableEntity
			}
			s, d := newServer()
			d.cfg.Connections = []model.Connection{{ID: "one", Name: "One", Type: model.ConnSingBox, Outbound: o}}
			raw, err := json.Marshal(d.cfg)
			require.NoError(t, err)
			w := do(t, s.Handler(), "POST", "/api/config/validate", string(raw), "secret", lan)
			require.Equal(t, want, w.Code, "response: %s", w.Body)
		})
	}
}

func TestConfigValidationSubscriptionHysteria2Ports(t *testing.T) {
	for _, tc := range []struct {
		name, ports string
		feed, valid bool
	}{
		{"feed with hopping ports", "20000:20003", true, testHasHysteria2},
		{"feed without endpoint port", "", true, false},
		{"feed over the port budget", "20000:20256", true, false},
		{"standalone still needs a base port", "20000:20003", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, d := newServer()
			out := map[string]any{
				"type": "hysteria2", "server": "vpn.example.test", "password": "example",
				"tls": map[string]any{"enabled": true},
			}
			if tc.ports != "" {
				out["server_ports"] = []string{tc.ports}
			}
			cn := model.Connection{ID: "one", Type: model.ConnSingBox, Outbound: out}
			if tc.feed {
				d.cfg.Subscriptions = []model.Subscription{{ID: "feed", URL: "https://provider.example/sub", Mode: model.SubscriptionAuto}}
				cn.Subscription = "feed"
			}
			d.cfg.Connections = []model.Connection{cn}
			raw, err := json.Marshal(d.cfg)
			require.NoError(t, err)
			want := http.StatusUnprocessableEntity
			if tc.valid {
				want = http.StatusOK
			}
			w := do(t, s.Handler(), "POST", "/api/config/validate", string(raw), "secret", lan)
			require.Equal(t, want, w.Code, "response: %s", w.Body.String())
		})
	}
}

// Engine validation constructs raw sing-box objects, which can read local files.
// A tokenless draft check must not do that or return the file content.
func TestTokenlessValidationRefusesRawProfileFile(t *testing.T) {
	const content = "local-file-content-marker"
	path := filepath.Join(t.TempDir(), "secret")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	withFile := model.Connection{ID: "raw", Type: model.ConnSingBox, Outbound: map[string]any{
		"type": "trojan", "server": "192.0.2.1", "server_port": 443, "password": "p",
		"tls": map[string]any{"enabled": true, "server_name": "example.com", "certificate_path": path},
	}}
	manual := model.Connection{ID: "manual", Type: model.ConnSingBox, Outbound: map[string]any{
		"type": "trojan", "server": "192.0.2.1", "server_port": 443, "password": "p",
		"tls": map[string]any{"enabled": true, "server_name": "example.com"},
	}}
	for _, tc := range []struct {
		name       string
		connection model.Connection
		token      string
		want       int
	}{
		{"tokenless file option", withFile, "", http.StatusForbidden},
		{"tokenless allowlisted outbound", manual, "", http.StatusOK},
		{"file option with token", withFile, "secret", http.StatusUnprocessableEntity},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, d := newServer()
			d.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
			draft := d.cfg.Clone()
			draft.Connections = []model.Connection{tc.connection}
			raw, err := json.Marshal(draft)
			require.NoError(t, err)
			w := do(t, s.Handler(), http.MethodPost, "/api/config/validate", string(raw), tc.token, lan)
			require.Equal(t, tc.want, w.Code, "validation: %s", w.Body)
			require.NotContains(t, w.Body.String(), content, "validation leaked local file content")
			var refusal struct{ Code string }
			if tc.want == http.StatusForbidden {
				require.NoError(t, json.Unmarshal(w.Body.Bytes(), &refusal), "refusal does not carry the token requirement code: %s", w.Body)
				require.Equal(t, "panel_token_required", refusal.Code, "refusal does not carry the token requirement code: %s", w.Body)
			}
		})
	}
}

func TestTokenlessApplyOmitsRawEngineErrors(t *testing.T) {
	const marker = "synthetic-engine-secret-marker"
	body := `{"api":{"listen":"0.0.0.0:8086","token_file":"/opt/etc/keenproxy/token","no_token_from":["192.168.7.0/24"]},"groups":[{"name":"g","target":"direct","entries":["example.com"]}]}`

	engineErr := fmt.Errorf("%w: create sing-box: initialize outbound: parse file: %s", daemon.ErrEngineApply, marker)

	t.Run("masks engine construction error without token", func(t *testing.T) {
		s, d := newServer()
		d.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
		d.failErr = engineErr
		w := do(t, s.Handler(), http.MethodPut, "/api/config", body, "", lan)
		require.Equal(t, http.StatusUnprocessableEntity, w.Code, "tokenless Apply: %s", w.Body)
		require.NotContains(t, w.Body.String(), marker, "tokenless Apply leaked internal engine error marker")
		var resp struct{ Error string }
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp), "tokenless Apply did not return a neutral error message: %s", w.Body)
		require.NotEmpty(t, resp.Error, "tokenless Apply did not return a neutral error message: %s", w.Body)
	})

	t.Run("reports rollback failure without exposing the underlying error", func(t *testing.T) {
		for _, authenticated := range []bool{false, true} {
			s, d := newServer()
			d.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
			d.failErr = fmt.Errorf("%w: %w", &daemon.ApplyRollbackError{}, engineErr)
			var token string
			if authenticated {
				token = s.Token
			}
			w := do(t, s.Handler(), http.MethodPut, "/api/config", body, token, lan)
			assert.Equal(t, http.StatusUnprocessableEntity, w.Code, "Apply (authenticated=%t): %s", authenticated, w.Body)
			assert.Contains(t, w.Body.String(), "rollback failed", "Apply (authenticated=%t): %s", authenticated, w.Body)
			assert.NotContains(t, w.Body.String(), marker, "Apply (authenticated=%t) leaked marker", authenticated)
		}
	})

	t.Run("preserves safe status responses without token", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			err      error
			wantCode int
			wantBody string
		}{
			{"panel token required", daemon.ErrPanelAccess, http.StatusForbidden, "panel_token_required"},
			{"stale config", daemon.ErrStaleConfig, http.StatusConflict, daemon.ErrStaleConfig.Error()},
			{"daemon starting", daemon.ErrConfigStarting, http.StatusServiceUnavailable, daemon.ErrConfigStarting.Error()},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s, d := newServer()
				d.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
				d.failErr = tc.err
				w := do(t, s.Handler(), http.MethodPut, "/api/config", body, "", lan)
				require.Equal(t, tc.wantCode, w.Code, "tokenless Apply %s: %s", tc.name, w.Body)
				require.Contains(t, w.Body.String(), tc.wantBody, "tokenless Apply %s", tc.name)
			})
		}
	})

	t.Run("shows validation and compile reasons without token", func(t *testing.T) {
		cycle := &model.Config{Connections: []model.Connection{
			{ID: "fi", Type: model.ConnLink, Link: "socks5://203.0.113.1:1080", Fallback: "nl"},
			{ID: "nl", Type: model.ConnLink, Link: "socks5://203.0.113.2:1080", Fallback: "fi"},
		}}
		cycle.Defaults()
		cycleErr := cycle.ValidateDraft()
		require.ErrorContains(t, cycleErr, "fallback cycle", "fixture did not produce a fallback cycle error")
		for _, tc := range []struct {
			name string
			err  error
		}{
			{"draft validation", cycleErr},
			{"wireguard compile", &compile.WireGuardError{Connection: "wg", Problems: []string{"peer.allowed_ips: invalid prefix"}}},
			{"link query compile", &compile.LinkQueryError{Connection: "link"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s, d := newServer()
				d.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
				d.failErr = tc.err
				w := do(t, s.Handler(), http.MethodPut, "/api/config", body, "", lan)
				var resp struct{ Error string }
				require.Equal(t, http.StatusUnprocessableEntity, w.Code, "tokenless Apply hid the reason %q: %s", tc.err, w.Body)
				require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp), "tokenless Apply hid the reason %q: %s", tc.err, w.Body)
				require.Equal(t, tc.err.Error(), resp.Error, "tokenless Apply hid the reason %q: %s", tc.err, w.Body)
			})
		}
	})

	t.Run("retains error details with token", func(t *testing.T) {
		s, d := newServer()
		d.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
		d.failErr = engineErr
		w := do(t, s.Handler(), http.MethodPut, "/api/config", body, "secret", lan)
		require.Equal(t, http.StatusUnprocessableEntity, w.Code, "authenticated Apply: %s", w.Body)
		require.Contains(t, w.Body.String(), marker, "authenticated Apply")
	})
}

func TestTokenlessEnableDisabledRawProfileRejected(t *testing.T) {
	const content = "disabled-raw-profile-secret-marker"
	path := filepath.Join(t.TempDir(), "secret")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	s, d := newServer()
	d.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
	d.cfg.Connections = []model.Connection{{
		ID:       "raw",
		Name:     "Raw",
		Type:     model.ConnSingBox,
		Disabled: true,
		Outbound: map[string]any{
			"type": "trojan", "server": "192.0.2.1", "server_port": 443, "password": "p",
			"tls": map[string]any{"enabled": true, "server_name": "example.com", "certificate_path": path},
		},
	}}
	draft := d.cfg.Clone()
	draft.Connections[0].Disabled = false
	raw, err := json.Marshal(draft)
	require.NoError(t, err)
	for _, req := range []struct{ method, path string }{
		{http.MethodPost, "/api/config/validate"},
		{http.MethodPut, "/api/config"},
	} {
		w := do(t, s.Handler(), req.method, req.path, string(raw), "", lan)
		require.Equal(t, http.StatusForbidden, w.Code, "%s %s enabling disabled raw profile without token: %s", req.method, req.path, w.Body)
		require.NotContains(t, w.Body.String(), content, "%s %s enabling disabled raw profile without token leaked file content", req.method, req.path)
		var refusal struct{ Code string }
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &refusal), "%s %s missing panel_token_required: %s", req.method, req.path, w.Body)
		require.Equal(t, "panel_token_required", refusal.Code, "%s %s missing panel_token_required: %s", req.method, req.path, w.Body)
	}
	require.Nil(t, d.applied, "saved configuration changed after refused enable")
	require.True(t, d.cfg.Connections[0].Disabled, "saved configuration changed after refused enable")
}
