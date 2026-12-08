package model

import (
	"fmt"
	"strings"
	"testing"
)

func wireGuardYAML(t *testing.T, wg string, disabled bool, upstreams string) []byte {
	t.Helper()
	return []byte(fmt.Sprintf(`lan: {interface: br0}
dns: {upstreams: %s}
connections:
  - id: wg
    name: WG
    type: wireguard
    disabled: %t
    wireguard: %s
`, upstreams, disabled, wg))
}

func wireGuardSection(endpoint, privateKey, publicKey, presharedKey, allowedIPs string) string {
	return fmt.Sprintf("{private_key: %q, address: [10.0.0.2/32], peer: {endpoint: %q, public_key: %q, preshared_key: %q, allowed_ips: %s}}",
		privateKey, endpoint, publicKey, presharedKey, allowedIPs)
}

// invalidPeers are values earlier releases saved. Load must keep accepting
// them; ValidateDraft must reject them on enabled connections.
func invalidPeers() []struct{ name, wg, want, secret string } {
	const endpoint = "203.0.113.10:51820"
	key := testWGKey(1)
	return []struct{ name, wg, want, secret string }{
		{"non-numeric port", wireGuardSection("1.2.3.4:abc", key, key, "", "[]"), "peer.endpoint: port must be", "abc"},
		{"port zero", wireGuardSection("vpn.example.com:0", key, key, "", "[]"), "peer.endpoint: port must be", "vpn.example.com"},
		{"port above range", wireGuardSection("vpn.example.com:99999", key, key, "", "[]"), "peer.endpoint: port must be", "99999"},
		{"empty host", wireGuardSection(":51820", key, key, "", "[]"), "peer.endpoint: missing host", "51820"},
		{"private key not base64", wireGuardSection(endpoint, "not a key", key, "", "[]"), "private_key: must be a 32-byte key", "not a key"},
		{"private key wrong length", wireGuardSection(endpoint, "cHJpdmF0ZQ==", key, "", "[]"), "private_key: must be a 32-byte key", "cHJpdmF0ZQ=="},
		{"private key unpadded", wireGuardSection(endpoint, strings.TrimSuffix(key, "="), key, "", "[]"), "private_key: must be a 32-byte key", strings.TrimSuffix(key, "=")},
		{"public key wrong length", wireGuardSection(endpoint, key, "cHVibGlj", "", "[]"), "peer.public_key: must be a 32-byte key", "cHVibGlj"},
		{"preshared key wrong length", wireGuardSection(endpoint, key, key, "c2hvcnQ=", "[]"), "peer.preshared_key: must be a 32-byte key", "c2hvcnQ="},
		{"allowed_ips not a prefix", wireGuardSection(endpoint, key, key, "", "[0.0.0.0]"), "peer.allowed_ips[0]: must be a CIDR prefix", "0.0.0.0"},
		{"allowed_ips garbage", wireGuardSection(endpoint, key, key, "", "[0.0.0.0/0, everything]"), "peer.allowed_ips[1]: must be a CIDR prefix", "everything"},
	}
}

func TestValidateDraftRejectsInvalidEnabledWireGuardPeer(t *testing.T) {
	for _, tc := range invalidPeers() {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Parse(wireGuardYAML(t, tc.wg, false, `["1.1.1.1"]`))
			if err != nil {
				t.Fatalf("a saved configuration must still load: %v", err)
			}
			err = cfg.ValidateDraft()
			if err == nil || !strings.Contains(err.Error(), `connection "wg": `+tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
			if strings.Contains(err.Error(), tc.secret) {
				t.Fatalf("error repeats the submitted value %q: %v", tc.secret, err)
			}
		})
	}
}

func TestValidateDraftKeepsInvalidDisabledWireGuardPeer(t *testing.T) {
	for _, tc := range invalidPeers() {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Parse(wireGuardYAML(t, tc.wg, true, `["1.1.1.1"]`))
			if err != nil {
				t.Fatal(err)
			}
			if err := cfg.ValidateDraft(); err != nil {
				t.Fatalf("a disabled saved peer must stay editable: %v", err)
			}
		})
	}
}

func TestValidateDraftAcceptsValidWireGuardPeer(t *testing.T) {
	key := testWGKey(1)
	for _, tc := range []struct{ name, wg string }{
		{"IPv4 endpoint", wireGuardSection("203.0.113.10:51820", key, key, "", "[]")},
		{"hostname endpoint", wireGuardSection("vpn.example.com:1", key, key, "", "[]")},
		{"IPv6 endpoint", wireGuardSection("[2001:db8::1]:65535", key, key, "", "[]")},
		{"preshared key and allowed_ips", wireGuardSection("203.0.113.10:51820", key, key, key, "[0.0.0.0/0, \"::/0\"]")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Parse(wireGuardYAML(t, tc.wg, false, `["1.1.1.1"]`))
			if err != nil {
				t.Fatal(err)
			}
			if err := cfg.ValidateDraft(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestValidateDraftRejectsDNSUpstreamPortZero(t *testing.T) {
	wg := wireGuardSection("203.0.113.10:51820", testWGKey(1), testWGKey(1), "", "[]")
	for _, tc := range []struct {
		upstreams string
		want      string
	}{
		{`["1.1.1.1", "udp://1.1.1.1:0"]`, "dns.upstreams[1]: port must be"},
		{`["tls://dns.example:0"]`, "dns.upstreams[0]: port must be"},
		{`["https://dns.example:0/dns-query"]`, "dns.upstreams[0]: port must be"},
	} {
		t.Run(tc.upstreams, func(t *testing.T) {
			cfg, err := Parse(wireGuardYAML(t, wg, false, tc.upstreams))
			if err != nil {
				t.Fatalf("a saved configuration must still load: %v", err)
			}
			if err := cfg.ValidateDraft(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
	for _, ok := range []string{`["1.1.1.1", "udp://1.1.1.1"]`, `["tls://dns.example:853"]`} {
		cfg, err := Parse(wireGuardYAML(t, wg, false, ok))
		if err != nil {
			t.Fatal(err)
		}
		if err := cfg.ValidateDraft(); err != nil {
			t.Fatalf("%s: %v", ok, err)
		}
	}
}
