package engine

import (
	"context"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription"
)

// Validate imported profiles with the same constructors Apply uses, without
// starting a listener or contacting the provider or proxy endpoint.
func TestValidateClashSubscriptionProfiles(t *testing.T) {
	const id = "11111111-2222-3333-8444-555555555555"
	for _, tc := range []struct {
		kind     string
		options  string
		fullOnly bool
		quic     bool
	}{
		{kind: "vless", options: ", uuid: " + id + ", tls: true, servername: proxy.example, network: ws, ws-opts: {path: '/proxy%25?ed=16', headers: {Host: proxy.example}}"},
		{kind: "trojan", options: ", password: fixture, network: grpc, grpc-opts: {grpc-service-name: service}"},
		{kind: "ss", options: ", cipher: aes-128-gcm, password: fixture, udp: true"},
		{kind: "socks5", options: ", username: test, password: fixture"},
		{kind: "http", options: ", tls: true, username: test, password: fixture", fullOnly: true},
		{kind: "vmess", options: ", uuid: " + id + ", alterId: 0, cipher: auto", fullOnly: true},
		{kind: "trusttunnel", options: ", username: test, password: fixture, alpn: [h2]"},
		{kind: "trusttunnel", options: ", username: test, password: fixture, quic: true, alpn: [h3], udp: true", quic: true},
		{kind: "anytls", options: ", password: fixture", fullOnly: true},
		{kind: "hysteria", options: ", auth-str: fixture, protocol: udp, up: 20 Mbps, down: 50 Mbps", quic: true},
		{kind: "hysteria2", options: ", password: fixture, ports: 20000-20004, hop-interval: 30", quic: true},
		{kind: "tuic", options: ", uuid: " + id + ", password: fixture, udp-relay-mode: native", quic: true},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			if tc.fullOnly && BuildVariant == "lite" || tc.quic && !quicIncluded {
				t.Skip("protocol is not included in this build")
			}
			body := "proxies:\n  - {name: Test, type: " + tc.kind + ", server: proxy.example, port: 443" + tc.options + "}\n"
			servers, err := subscription.Parse([]byte(body))
			if err != nil || len(servers) != 1 {
				t.Fatalf("expected one proxy, got %d: %v", len(servers), err)
			}
			if err := Validate(context.Background(), outboundConfig(t, servers[0].Outbound)); err != nil {
				t.Fatal(err)
			}
		})
	}
}
