package model

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

const (
	malformedQueryLink = "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?security=tls&sni=a.example&type=ws&path=/a;b"
	correctedQueryLink = "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?security=tls&sni=a.example&type=ws&path=%2Fa%3Bb"
)

// detourCarriers returns a native WireGuard carrier and a router-interface
// carrier, the two kinds a detoured link can use.
func detourCarriers() map[string]Connection {
	return map[string]Connection{
		"native carrier": {ID: "carrier", Type: ConnWireGuard, WireGuard: &WireGuard{
			PrivateKey: testWGKey(1), Address: []string{"10.0.0.2/32"},
			Peer: WGPeer{Endpoint: "192.0.2.1:51820", PublicKey: testWGKey(9)},
		}},
		"router-interface carrier": {ID: "carrier", Type: ConnSingBox,
			Outbound: map[string]any{"type": "direct", "bind_interface": "wg0"}},
	}
}

// Earlier releases dropped malformed query pairs, so saved links can contain
// them. Validation must keep such a configuration loadable for correction.
func TestValidateKeepsSavedLinkWithMalformedQuery(t *testing.T) {
	for name, yaml := range map[string]string{
		"enabled":  "connections: [{id: saved, type: link, link: '" + malformedQueryLink + "'}]\n",
		"disabled": "connections: [{id: saved, type: link, disabled: true, link: '" + malformedQueryLink + "'}]\n",
		"subscription member": "subscriptions: [{id: feed, url: 'https://feed.example/sub'}]\n" +
			"connections: [{id: saved, type: link, subscription: feed, link: '" + malformedQueryLink + "'}]\n",
	} {
		if _, err := Parse([]byte(yaml)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, carrier := range detourCarriers() {
		for _, disabled := range []bool{false, true} {
			for _, link := range []string{malformedQueryLink, correctedQueryLink} {
				cfg := &Config{}
				cfg.Defaults()
				cfg.Connections = []Connection{carrier,
					{ID: "saved", Type: ConnLink, Link: link, Detour: "carrier", Disabled: disabled}}
				if err := cfg.Validate(); err != nil {
					t.Errorf("%s, disabled=%t, link %q: %v", name, disabled, link, err)
				}
			}
		}
	}
	_, err := Parse([]byte("connections: [{id: saved, type: link, link: 'vless://u@h.example:443?type=kcp'}]\n"))
	if err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Errorf("other link errors must still be rejected, got %v", err)
	}
}

// Deferring detour checks for an unparsed link must not skip them once the
// link parses: a hostname server is still rejected on a native carrier.
func TestDetourChecksStillApplyToParsedLinks(t *testing.T) {
	cfg := &Config{}
	cfg.Defaults()
	cfg.Connections = []Connection{detourCarriers()["native carrier"],
		{ID: "saved", Type: ConnLink, Link: strings.Replace(correctedQueryLink, "203.0.113.10", "h.example", 1), Detour: "carrier"}}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "IP literal") {
		t.Fatalf("expected the detour IP literal check, got %v", err)
	}
}

// testWGKey returns a synthetic low-entropy WireGuard key.
func testWGKey(b byte) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32))
}
