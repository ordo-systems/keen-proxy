package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The panel validates the whole draft before staging a detoured connection
// edit. With several saved malformed links, a correction stages only after
// the other affected sources are switched off; the final draft with every
// source corrected and switched back on must validate for Apply.
func TestMalformedDetouredLinksStageWhileSwitchedOff(t *testing.T) {
	const (
		broken = "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?security=tls&sni=a.example&type=ws&path=/a;b"
		fixed  = "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?security=tls&sni=a.example&type=ws&path=%2Fa%3Bb"
	)
	key := func(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }
	draft := func(native, iface string, off bool) []model.Connection {
		return []model.Connection{
			{ID: "native", Name: "native", Type: model.ConnWireGuard, WireGuard: &model.WireGuard{
				PrivateKey: key(1), Address: []string{"10.0.0.2/32"},
				Peer: model.WGPeer{Endpoint: "192.0.2.1:51820", PublicKey: key(9)},
			}},
			{ID: "iface", Name: "iface", Type: model.ConnSingBox, Outbound: map[string]any{"type": "direct", "bind_interface": "wg0"}},
			{ID: "via-native", Name: "via-native", Type: model.ConnLink, Link: native, Detour: "native", Disabled: off},
			{ID: "via-iface", Name: "via-iface", Type: model.ConnLink, Link: iface, Detour: "iface", Disabled: off},
		}
	}
	for _, step := range []struct {
		name        string
		connections []model.Connection
		rejects     string
	}{
		{"correct one while the other is on", draft(fixed, broken, false), "via-iface"},
		{"correct the first while both are off", draft(fixed, broken, true), ""},
		{"correct the second while both are off", draft(fixed, fixed, true), ""},
		{"switch both back on for Apply", draft(fixed, fixed, false), ""},
	} {
		s, d := newServer()
		d.cfg.Connections = step.connections
		raw, err := json.Marshal(d.cfg)
		require.NoError(t, err)
		w := do(t, s.Handler(), "POST", "/api/config/validate", string(raw), "secret", lan)
		if step.rejects == "" {
			require.Equal(t, http.StatusOK, w.Code, "%s: body %s", step.name, w.Body)
		} else {
			require.Equal(t, http.StatusUnprocessableEntity, w.Code, "%s: body %s", step.name, w.Body)
			require.Contains(t, w.Body.String(), step.rejects, "%s: expected a rejection naming %s", step.name, step.rejects)
			require.NotContains(t, w.Body.String(), "a;b", "%s: expected a rejection without the query", step.name)
		}
	}
}

func TestMalformedLinkQueryDraftAndImportRequireExactSavedEntry(t *testing.T) {
	const (
		escape = "%QZ"
		link   = "anytls://fixture-link-password@vpn.example.test:443?security=none&sni=" + escape
	)
	for _, auth := range []struct{ name, token string }{{"token", "secret"}, {"trusted LAN", ""}} {
		t.Run(auth.name, func(t *testing.T) {
			s, d := newServer()
			d.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
			h := s.Handler()
			check := func(path, body string, want int, reason string) {
				t.Helper()
				w := do(t, h, http.MethodPost, path, body, auth.token, lan)
				assert.Equal(t, want, w.Code, "%s: body %s", path, w.Body)
				assert.Contains(t, w.Body.String(), reason, "%s: body %s", path, w.Body)
				if want >= 400 {
					assert.NotContains(t, w.Body.String(), escape, "%s: response exposed the rejected link or parser details: %s", path, w.Body)
					assert.NotContains(t, w.Body.String(), "fixture-link-password", "%s: response exposed the rejected link or parser details: %s", path, w.Body)
					assert.NotContains(t, w.Body.String(), "vpn.example.test", "%s: response exposed the rejected link or parser details: %s", path, w.Body)
				}
			}
			validate := func(cn model.Connection, want int, reason string) {
				t.Helper()
				raw, err := json.Marshal(model.Config{Connections: []model.Connection{cn}})
				require.NoError(t, err)
				check("/api/config/validate", string(raw), want, reason)
			}
			const reason = `link has a malformed query; correct the link and apply`
			cn := model.Connection{ID: "saved", Type: model.ConnLink, Link: link, Disabled: true}
			validate(cn, http.StatusUnprocessableEntity, reason)
			d.cfg.Connections = []model.Connection{cn}
			validate(cn, http.StatusOK, "")
			modified := cn
			modified.Link += "#changed"
			validate(modified, http.StatusUnprocessableEntity, reason)
			modified = cn
			modified.Disabled = false
			validate(modified, http.StatusUnprocessableEntity, reason)
			d.cfg.Connections[0].Disabled = false
			validate(cn, http.StatusOK, "")
			check("/api/config/import", `{"yaml":"connections: [{id: saved, type: link, disabled: true, link: '`+link+`'}]"}`, http.StatusBadRequest, reason)
			check("/api/links/parse", `{"link":"`+link+`"}`, http.StatusUnprocessableEntity, "invalid link query")
		})
	}
}
