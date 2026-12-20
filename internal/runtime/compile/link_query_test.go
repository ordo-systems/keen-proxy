package compile

import (
	"bytes"
	"encoding/base64"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/protocols/links"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A saved link with a malformed query must never become a partial outbound,
// whether it dials directly or through a detour carrier.
func TestMalformedLinkQueryIsNotActivated(t *testing.T) {
	const link = "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?security=tls&sni=a.example&type=ws&path=/a;b"
	carriers := map[string]*model.Connection{
		"standalone": nil,
		"native carrier": {ID: "carrier", Type: model.ConnWireGuard, WireGuard: &model.WireGuard{
			PrivateKey: testWGKey(1), Address: []string{"10.0.0.2/32"},
			Peer: model.WGPeer{Endpoint: "192.0.2.1:51820", PublicKey: testWGKey(9)},
		}},
		"router-interface carrier": {ID: "carrier", Type: model.ConnSingBox,
			Outbound: map[string]any{"type": "direct", "bind_interface": "wg0"}},
	}
	for name, carrier := range carriers {
		cfg := &model.Config{}
		cfg.Defaults()
		source := model.Connection{ID: "saved", Type: model.ConnLink, Link: link}
		if carrier != nil {
			source.Detour = carrier.ID
			cfg.Connections = append(cfg.Connections, *carrier)
		}
		cfg.Connections = append(cfg.Connections, source)
		require.NoError(t, cfg.Validate(), "%s", name)
		_, err := connectionGraph(cfg, false)
		var linkQuery *LinkQueryError
		require.ErrorAs(t, err, &linkQuery, "%s: expected LinkQueryError for the saved connection", name)
		require.Equal(t, "saved", linkQuery.Connection, "%s: expected LinkQueryError for the saved connection", name)
		require.ErrorIs(t, err, links.ErrMalformedQuery, "%s: expected LinkQueryError for the saved connection", name)
		assert.NotContains(t, err.Error(), "a;b", "%s: error exposes the rejected query pair", name)

		cfg.Connections[len(cfg.Connections)-1].Disabled = true
		out, err := connectionGraph(cfg, false)
		require.NoError(t, err, "%s: a disabled connection must not be compiled", name)
		for _, o := range out.outbounds {
			if o["tag"] == "saved" {
				require.Equal(t, "block", o["type"], "%s: disabled connection produced a %v outbound", name, o["type"])
			}
		}
	}
}

// testWGKey returns a synthetic low-entropy WireGuard key.
func testWGKey(b byte) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32))
}
