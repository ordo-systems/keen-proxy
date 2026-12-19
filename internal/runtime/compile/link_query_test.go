package compile

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/protocols/links"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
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
		if err := cfg.Validate(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		_, err := connectionGraph(cfg, false)
		var linkQuery *LinkQueryError
		if !errors.As(err, &linkQuery) || linkQuery.Connection != "saved" || !errors.Is(err, links.ErrMalformedQuery) {
			t.Fatalf("%s: expected LinkQueryError for the saved connection, got %v", name, err)
		}
		if strings.Contains(err.Error(), "a;b") {
			t.Errorf("%s: error exposes the rejected query pair: %v", name, err)
		}

		cfg.Connections[len(cfg.Connections)-1].Disabled = true
		out, err := connectionGraph(cfg, false)
		if err != nil {
			t.Fatalf("%s: a disabled connection must not be compiled: %v", name, err)
		}
		for _, o := range out.outbounds {
			if o["tag"] == "saved" && o["type"] != "block" {
				t.Fatalf("%s: disabled connection produced a %v outbound", name, o["type"])
			}
		}
	}
}

// testWGKey returns a synthetic low-entropy WireGuard key.
func testWGKey(b byte) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32))
}
