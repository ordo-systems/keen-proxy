package model

import (
	"fmt"
	"strings"
	"testing"
)

func wireGuardYAML(t *testing.T, wg string) []byte {
	t.Helper()
	return []byte(fmt.Sprintf(`lan: {interface: br0}
dns: {upstreams: ["1.1.1.1"]}
connections:
  - id: wg
    name: WG
    type: wireguard
    wireguard: %s
`, wg))
}

func wireGuardSection(endpoint, privateKey, publicKey, presharedKey, allowedIPs string) string {
	return fmt.Sprintf("{private_key: %q, address: [10.0.0.2/32], peer: {endpoint: %q, public_key: %q, preshared_key: %q, allowed_ips: %s}}",
		privateKey, endpoint, publicKey, presharedKey, allowedIPs)
}

func TestValidateWireGuardRejectsInvalidPeer(t *testing.T) {
	const endpoint = "203.0.113.10:51820"
	key := testWGKey(1)
	cases := []struct {
		name string
		wg   string
		want string
	}{
		{"non-numeric port", wireGuardSection("1.2.3.4:abc", key, key, "", "[]"), "peer.endpoint"},
		{"port zero", wireGuardSection("vpn.example.com:0", key, key, "", "[]"), "peer.endpoint"},
		{"port above range", wireGuardSection("vpn.example.com:99999", key, key, "", "[]"), "peer.endpoint"},
		{"empty host", wireGuardSection(":51820", key, key, "", "[]"), "peer.endpoint"},
		{"missing port", wireGuardSection("vpn.example.com", key, key, "", "[]"), "peer.endpoint"},
		{"private key not base64", wireGuardSection(endpoint, "not a key", key, "", "[]"), "private_key"},
		{"private key wrong length", wireGuardSection(endpoint, "cHJpdmF0ZQ==", key, "", "[]"), "private_key"},
		{"private key unpadded", wireGuardSection(endpoint, strings.TrimSuffix(key, "="), key, "", "[]"), "private_key"},
		{"public key wrong length", wireGuardSection(endpoint, key, "cHVibGlj", "", "[]"), "peer.public_key"},
		{"preshared key wrong length", wireGuardSection(endpoint, key, key, "c2hvcnQ=", "[]"), "peer.preshared_key"},
		{"allowed_ips not a prefix", wireGuardSection(endpoint, key, key, "", "[0.0.0.0]"), "peer.allowed_ips"},
		{"allowed_ips garbage", wireGuardSection(endpoint, key, key, "", "[everything]"), "peer.allowed_ips"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(wireGuardYAML(t, tc.wg))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want mention of %q", err, tc.want)
			}
		})
	}
}

func TestValidateWireGuardAcceptsValidPeer(t *testing.T) {
	key := testWGKey(1)
	cases := []struct {
		name string
		wg   string
	}{
		{"IPv4 endpoint", wireGuardSection("203.0.113.10:51820", key, key, "", "[]")},
		{"hostname endpoint", wireGuardSection("vpn.example.com:1", key, key, "", "[]")},
		{"IPv6 endpoint", wireGuardSection("[2001:db8::1]:65535", key, key, "", "[]")},
		{"preshared key and allowed_ips", wireGuardSection("203.0.113.10:51820", key, key, key, "[0.0.0.0/0, \"::/0\"]")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse(wireGuardYAML(t, tc.wg)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestParseUpstreamRejectsInvalidPort(t *testing.T) {
	for _, in := range []string{"udp://1.1.1.1:0", "tls://dns.example:0", "https://dns.example:0/dns-query", "udp://1.1.1.1:65536", "udp://1.1.1.1:abc"} {
		t.Run(in, func(t *testing.T) {
			if got, err := ParseUpstream(in); err == nil {
				t.Fatalf("ParseUpstream(%q) = %+v, want error", in, got)
			}
		})
	}
}
