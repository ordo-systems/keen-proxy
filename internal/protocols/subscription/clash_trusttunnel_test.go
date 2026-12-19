package subscription

import (
	"bytes"
	"encoding/json"
	"maps"
	"reflect"
	"testing"

	"github.com/sagernet/sing-box/option"
)

func parseClashTrustTunnelTest(t *testing.T, fields string) map[string]any {
	t.Helper()
	servers, err := Parse([]byte("proxies:\n- name: tunnel\n  type: trusttunnel\n  server: edge.example\n  port: 443\n" + fields))
	if err != nil || len(servers) != 1 {
		t.Fatalf("Parse() returned %d servers, err = %v", len(servers), err)
	}
	out := servers[0].Outbound
	// Decode with the pinned engine's option struct so a mistyped field cannot
	// pass as a valid TrustTunnel profile.
	raw := maps.Clone(out)
	delete(raw, "type")
	body, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var options option.TrustTunnelOutboundOptions
	if err := decoder.Decode(&options); err != nil {
		t.Fatalf("engine options: %v", err)
	}
	return out
}

func TestParseClashTrustTunnel(t *testing.T) {
	tests := []struct {
		name   string
		fields string
		want   map[string]any
	}{
		{
			name: "HTTP/2 defaults",
			fields: `  username: user
  password: fixture
  health-check: true
  sni: cert.example
  alpn: [h2]
  client-fingerprint: chrome
  ech-opts: {enable: true, query-server-name: configs.example}
  max-connections: 8
  min-streams: 5
  cwnd: 32
  congestion-controller: new_reno
`,
			want: map[string]any{
				"type": "trusttunnel", "server": "edge.example", "server_port": 443,
				"username": "user", "password": "fixture", "network": "tcp", "health_check": true,
				"quic_congestion_control": nil,
				"tls": map[string]any{
					"enabled": true, "server_name": "cert.example", "alpn": []string{"h2"},
					"utls": map[string]any{"enabled": true, "fingerprint": "chrome"},
					"ech":  map[string]any{"enabled": true, "query_server_name": "configs.example"},
				},
			},
		},
		{
			name: "UDP enabled",
			fields: `  username: user
  password: fixture
  udp: true
`,
			want: map[string]any{
				"network": nil,
				"tls":     map[string]any{"enabled": true, "server_name": "edge.example"},
			},
		},
		{
			name: "HTTP/3 QUIC settings",
			fields: `  username: user
  password: fixture
  udp: true
  quic: true
  congestion-controller: cubic
  bbr-profile: standard
  health-check: true
  alpn: [h3]
  skip-cert-verify: true
  client-fingerprint: chrome
`,
			want: map[string]any{
				"quic": true, "quic_congestion_control": "cubic", "health_check": true,
				"network": nil,
				"tls": map[string]any{
					"enabled": true, "server_name": "edge.example", "insecure": true, "alpn": []string{"h3"},
				},
			},
		},
		{
			name:   "HTTP/3 omitted controller keeps NewReno",
			fields: "  username: user\n  password: fixture\n  quic: true\n",
			want:   map[string]any{"quic": true, "quic_congestion_control": "reno"},
		},
		{
			name:   "HTTP/3 explicit NewReno",
			fields: "  username: user\n  password: fixture\n  quic: true\n  congestion-controller: new_reno\n",
			want:   map[string]any{"quic_congestion_control": "reno"},
		},
		{
			name:   "HTTP/3 BBR alias",
			fields: "  username: user\n  password: fixture\n  quic: true\n  congestion-controller: bbr_meta_v2\n",
			want:   map[string]any{"quic_congestion_control": "bbr"},
		},
		{
			name: "explicit TCP",
			fields: `  username: user
  password: fixture
  udp: false
`,
			want: map[string]any{"network": "tcp"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out := parseClashTrustTunnelTest(t, tc.fields)
			for key, want := range tc.want {
				if got := out[key]; !reflect.DeepEqual(got, want) {
					t.Errorf("%s = %#v, want %#v", key, got, want)
				}
			}
			if tc.name == "HTTP/3 QUIC settings" && out["bbr_profile"] != nil {
				t.Error("the default BBR profile was passed as an engine option")
			}
		})
	}
}

func TestRejectNonportableClashTrustTunnel(t *testing.T) {
	const base = `  username: user
  password: fixture
`
	tests := map[string]string{
		"missing username":              "  password: fixture\n",
		"missing password":              "  username: user\n",
		"custom maximum connections":    base + "  max-connections: 9\n",
		"custom minimum streams":        base + "  min-streams: 4\n",
		"custom maximum streams":        base + "  max-streams: 8\n",
		"custom QUIC congestion window": base + "  quic: true\n  cwnd: 64\n",
		"non-default BBR profile":       base + "  quic: true\n  bbr-profile: aggressive\n",
		"unknown congestion controller": base + "  quic: true\n  congestion-controller: bbr2\n",
		"unsupported BBR v1":            base + "  quic: true\n  congestion-controller: bbr_meta_v1\n",
		"HTTP/2 ALPN without h2":        base + "  alpn: [h3]\n",
		"HTTP/3 ALPN without h3":        base + "  quic: true\n  alpn: [h2]\n",
		"unknown HTTP/2 fingerprint":    base + "  client-fingerprint: fixture\n",
		"independent verification name": base + "  name-cert-verify: cert.example\n",
		"full certificate pin":          base + "  fingerprint: abcd\n",
		"conflicting TLS names":         base + "  sni: one.example\n  servername: two.example\n",
	}
	for name, fields := range tests {
		t.Run(name, func(t *testing.T) {
			body := "proxies:\n- name: nonportable\n  type: trusttunnel\n  server: edge.example\n  port: 443\n" + fields +
				"- {name: fallback, type: trusttunnel, server: fallback.example, port: 443, username: test, password: fixture}\n"
			servers, err := Parse([]byte(body))
			if err != nil || len(servers) != 1 || servers[0].Name != "fallback" {
				t.Fatalf("expected only the valid profile, got %d profiles, err=%v", len(servers), err)
			}
		})
	}
}
