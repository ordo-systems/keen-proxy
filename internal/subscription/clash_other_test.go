package subscription

import (
	"reflect"
	"testing"
)

func TestParseClashOther(t *testing.T) {
	tests := []struct {
		name string
		kind string
		yaml string
		want map[string]any
	}{
		{
			name: "hysteria bandwidth authentication and QUIC settings", kind: "hysteria",
			yaml: `port: 443, protocol: udp, up: 20, down: "500 KBps", auth: c2VjcmV0, auth-str: ignored,
  obfs: fixture, sni: cert.example, skip-cert-verify: true, alpn: [hysteria],
  recv-window-conn: 1048576, recv-window: 2097152, disable_mtu_discovery: true`,
			want: map[string]any{
				"server_port": 443, "up": "2500000 Bps", "down": "500000 Bps", "auth": "c2VjcmV0", "obfs": "fixture",
				"recv_window": uint64(1048576), "recv_window_conn": uint64(2097152), "disable_mtu_discovery": true,
				"tls": map[string]any{"enabled": true, "server_name": "cert.example", "insecure": true, "alpn": []string{"hysteria"}},
			},
		},
		{
			name: "hysteria2 gecko and randomized hops", kind: "hysteria2",
			yaml: `ports: "12000-12004/13000,14000-14005", hop-interval: "15-30", password: "id:secret", up: "4 MBps",
  down: "1 Gbps", obfs: gecko, obfs-password: fixture, obfs-min-packet-size: 512, obfs-max-packet-size: 1200,
  bbr-profile: aggressive, sni: cert.example`,
			want: map[string]any{
				"server_ports": []string{"12000:12004", "13000:13000", "14000:14005"}, "hop_interval": "15s", "hop_interval_max": "30s",
				"password": "id:secret", "up_mbps": 32, "down_mbps": 1000, "bbr_profile": "aggressive",
				"obfs": map[string]any{"type": "gecko", "password": "fixture", "min_packet_size": 512, "max_packet_size": 1200},
				"tls":  map[string]any{"enabled": true, "server_name": "cert.example"},
			},
		},
		{
			name: "hysteria2 salamander and fixed hop", kind: "hysteria2",
			yaml: `port: 443, ports: "12300-12305", hop-interval: 20, password: fixture,
  obfs: salamander, obfs-password: transport, sni: cert.example`,
			want: map[string]any{
				"server_ports": []string{"12300:12305"}, "hop_interval": "20s", "password": "fixture",
				"obfs": map[string]any{"type": "salamander", "password": "transport"},
			},
		},
		{
			name: "hysteria port ranges with synthesized base port", kind: "hysteria",
			yaml: `ports: "12000,13000-13002", up: 20, down: "30 Mbps", auth-str: fixture`,
			want: map[string]any{
				"server_port": 12000, "server_ports": []string{"12000:12000", "13000:13002"}, "hop_interval": "10s", "auth_str": "fixture",
			},
		},
		{
			name: "tuic v5 TLS QUIC and UDP relay", kind: "tuic",
			yaml: `port: 443, uuid: "00000000-0000-0000-0000-000000000001", password: fixture,
  congestion-controller: bbr, udp-relay-mode: quic, reduce-rtt: true, disable-sni: true, skip-cert-verify: true`,
			want: map[string]any{
				"uuid": "00000000-0000-0000-0000-000000000001", "password": "fixture", "congestion_control": "bbr",
				"udp_relay_mode": "quic", "zero_rtt_handshake": true,
				"tls": map[string]any{"enabled": true, "server_name": "edge.example", "insecure": true, "disable_sni": true, "alpn": []string{"h3"}},
			},
		},
		{
			name: "tuic native relay by default", kind: "tuic",
			yaml: `port: 443, uuid: "00000000-0000-0000-0000-000000000001", password: fixture`,
			want: map[string]any{"udp_relay_mode": nil, "udp_over_stream": nil, "congestion_control": nil},
		},
		{
			name: "tuic standard BBR profile is not emitted", kind: "tuic",
			yaml: `port: 443, uuid: "00000000-0000-0000-0000-000000000001", password: fixture, bbr-profile: standard`,
			want: map[string]any{"bbr_profile": nil},
		},
		{
			name: "tuic UDP over stream version two", kind: "tuic",
			yaml: `port: 443, uuid: "00000000-0000-0000-0000-000000000001", password: fixture,
  udp-over-stream: true, udp-over-stream-version: 2, udp-relay-mode: native`,
			want: map[string]any{"udp_over_stream": true},
		},
		{
			name: "tuic IP override keeps default TLS name", kind: "tuic",
			yaml: `port: 443, ip: 192.0.2.42, uuid: "00000000-0000-0000-0000-000000000001", password: fixture`,
			want: map[string]any{
				"server": "192.0.2.42",
				"tls":    map[string]any{"enabled": true, "server_name": "edge.example", "alpn": []string{"h3"}},
			},
		},
		{
			name: "anytls authentication and idle sessions", kind: "anytls",
			yaml: `port: 443, password: "secret with spaces", idle-session-check-interval: 12, idle-session-timeout: 90,
  min-idle-session: 2, udp: true, client-fingerprint: chrome, sni: cert.example, alpn: ["http/1.1", h2]`,
			want: map[string]any{
				"password": "secret with spaces", "idle_session_check_interval": "12s", "idle_session_timeout": "1m30s", "min_idle_session": 2,
				"tls": map[string]any{"enabled": true, "server_name": "cert.example", "alpn": []string{"http/1.1", "h2"},
					"utls": map[string]any{"enabled": true, "fingerprint": "chrome"}},
			},
		},
		{
			name: "anytls TLS default and ECH override", kind: "anytls",
			yaml: `port: 443, password: fixture, ech-opts: {enable: true, query-server-name: configs.example}`,
			want: map[string]any{
				"tls": map[string]any{"enabled": true, "server_name": "edge.example",
					"ech": map[string]any{"enabled": true, "query_server_name": "configs.example"}},
			},
		},
		{
			name: "socks5 defaults to TCP only", kind: "socks5",
			yaml: `port: 1080, username: user, password: fixture`,
			want: map[string]any{"type": "socks", "version": "5", "username": "user", "password": "fixture", "network": "tcp"},
		},
		{
			name: "socks5 supports UDP associate when enabled", kind: "socks5",
			yaml: `port: 1080, udp: true`,
			want: map[string]any{"type": "socks", "version": "5", "network": nil},
		},
		{
			name: "HTTP CONNECT auth headers and optional TLS", kind: "http",
			yaml: `port: 8443, tls: true, sni: cert.example, username: user, password: fixture,
  headers: {Host: route.example, X-Proxy-Group: default}`,
			want: map[string]any{
				"username": "user", "password": "fixture", "tls": map[string]any{"enabled": true, "server_name": "cert.example"},
				"headers": map[string]string{"Host": "route.example", "X-Proxy-Group": "default"},
			},
		},
		{
			name: "plain HTTP CONNECT", kind: "http",
			yaml: `port: 8080, headers: {X-Proxy-Group: default}`,
			want: map[string]any{"server_port": 8080, "tls": nil, "headers": map[string]string{"X-Proxy-Group": "default"}},
		},
		{
			name: "HTTP proxy-authorization header alone", kind: "http",
			yaml: `port: 8080, headers: {proxy-authorization: "Fixture example"}`,
			want: map[string]any{"headers": map[string]string{"Proxy-Authorization": "Fixture example"}},
		},
		{
			name: "hysteria2 explicit TLS drops TCP dial options", kind: "hysteria2",
			yaml: `ports: "12300-12305", password: fixture, tls: true, tfo: true, mptcp: true`,
			want: map[string]any{
				"tcp_fast_open": nil, "tcp_multi_path": nil,
				"tls": map[string]any{"enabled": true, "server_name": "edge.example"},
			},
		},
		{
			name: "tuic disable-sni implies insecure and preserves explicit ALPN", kind: "tuic",
			yaml: `port: 443, uuid: "00000000-0000-0000-0000-000000000001", password: fixture, disable-sni: true, alpn: [h3, custom]`,
			want: map[string]any{
				"tls": map[string]any{"enabled": true, "server_name": "edge.example", "insecure": true, "disable_sni": true, "alpn": []string{"h3", "custom"}},
			},
		},
		{
			name: "anytls keeps mptcp with explicit TLS", kind: "anytls",
			yaml: `port: 443, password: fixture, tls: true, mptcp: true`,
			want: map[string]any{
				"tcp_multi_path": true,
				"tls":            map[string]any{"enabled": true, "server_name": "edge.example"},
			},
		},
		{
			name: "socks5 explicit false TLS and UDP stays TCP only", kind: "socks5",
			yaml: `port: 1080, tls: false, udp: false`,
			want: map[string]any{"type": "socks", "version": "5", "tls": nil, "network": "tcp"},
		},
		{
			name: "plain HTTP CONNECT explicit false TLS", kind: "http",
			yaml: `port: 8080, tls: false`,
			want: map[string]any{"server_port": 8080, "tls": nil},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			profile := "proxies: [{name: node, server: edge.example, type: " + tc.kind + ", " + tc.yaml + "}]"
			servers, err := Parse([]byte(profile))
			if err != nil {
				t.Fatal(err)
			}
			out := servers[0].Outbound
			for key, want := range tc.want {
				if want == nil {
					if _, present := out[key]; present {
						t.Errorf("%s is present, want omitted", key)
					}
					continue
				}
				if got := out[key]; !reflect.DeepEqual(got, want) {
					t.Errorf("%s = %#v, want %#v", key, got, want)
				}
			}
			if tc.kind == "hysteria2" && out["server_port"] != nil {
				t.Error("an ignored Hysteria2 base port survived hopping conversion")
			}
			if out["auth"] != nil && out["auth_str"] != nil {
				t.Error("Hysteria auth-str must not override its base64 credential")
			}
			if out["udp_over_stream"] == true && out["udp_relay_mode"] != nil {
				t.Error("TUIC UDP over stream excludes the native relay setting")
			}
		})
	}
}

func TestRejectNonportableClashOther(t *testing.T) {
	const hy = `type: hysteria, port: 443, up: 20, down: 30, auth-str: fixture, `
	const hy2 = `type: hysteria2, port: 443, password: fixture, `
	const tuic = `type: tuic, port: 443, uuid: "00000000-0000-0000-0000-000000000001", password: fixture, `
	const anytls = `type: anytls, port: 443, password: fixture, `
	const socks = `type: socks5, port: 1080, `
	const http = `type: http, port: 443, `
	tests := map[string]string{
		"Hysteria non-QUIC transport":            hy + "protocol: faketcp",
		"invalid Hysteria base64 auth":           hy + `auth: "!invalid"`,
		"Hysteria range below native minimum":    hy + `ports: "12000-12004", hop-interval: 1`,
		"Hysteria2 excess hopping ports":         hy2 + `ports: "12000-12256"`,
		"Hysteria2 malformed hopping ranges":     hy2 + `ports: "12000-65536"`,
		"Hysteria2 rate cannot fit integer Mbps": hy2 + `up: "200 Kbps"`,
		"Hysteria2 Realm mode":                   hy2 + `realm-opts: {enable: true}`,
		"Hysteria2 unsupported BBR profile":      hy2 + "bbr-profile: unsupported",
		"unknown Hysteria2 obfs":                 hy2 + `obfs: unsupported, obfs-password: fixture`,
		"missing Hysteria2 obfs password":        hy2 + `obfs: salamander`,
		"invalid Gecko packet sizes":             hy2 + `obfs: gecko, obfs-password: fixture, obfs-min-packet-size: 1000, obfs-max-packet-size: 700`,
		"TUIC v4 token":                          `type: tuic, port: 443, token: fixture`,
		"invalid TUIC UUID":                      `type: tuic, port: 443, uuid: invalid, password: fixture`,
		"TUIC nonportable heartbeat":             tuic + "heartbeat-interval: 5000",
		"TUIC unsupported congestion controller": tuic + "congestion-controller: unsupported",
		"TUIC aggressive BBR profile":            tuic + "bbr-profile: aggressive",
		"TUIC legacy UDP over stream":            tuic + "udp-over-stream: true",
		"TUIC invalid relay":                     tuic + "udp-relay-mode: unknown",
		"TUIC non-address IP override":           tuic + "ip: override.example",
		"AnyTLS TLS-carrier requirement":         anytls + `shadow-tls-opts: {version: 3, password: fixture}`,
		"AnyTLS explicit TCP only":               anytls + "udp: false",
		"AnyTLS custom metadata":                 anytls + "client-metadata: custom",
		"negative AnyTLS timeout":                anytls + "idle-session-timeout: -1",
		"nonportable SOCKS TLS":                  socks + "tls: true",
		"SOCKS password without username":        socks + "password: fixture",
		"HTTP full certificate pin":              http + "tls: true, fingerprint: abcd",
		"HTTP independent verification name":     http + "tls: true, name-cert-verify: cert.example",
		"unsupported header list":                http + "headers: {X-Proxy-Group: [first, second]}",
		"HTTP proxy-authorization credentials":   http + `username: user, password: fixture, headers: {proxy-authorization: "Fixture example"}`,
		"HTTP duplicate headers ignoring case":   http + "headers: {X-Proxy-Group: first, x-proxy-group: second}",
		"HTTP username alone":                    http + "username: user",
		"SOCKS mux wrapper":                      socks + "smux: {enabled: true}",
		"Hysteria2 mux wrapper":                  hy2 + "smux: {enabled: true}",
		"Hysteria explicit false TLS":            hy + "tls: false",
		"Hysteria empty ALPN list":               hy + "alpn: []",
		"Hysteria2 client fingerprint":           hy2 + "client-fingerprint: chrome",
		"TUIC empty ALPN list":                   tuic + "alpn: []",
		"TUIC disable-sni with ECH":              tuic + "disable-sni: true, ech-opts: {enable: true, query-server-name: configs.example}",
		"AnyTLS invalid client fingerprint":      anytls + "client-fingerprint: invalid",
		"AnyTLS TCP fast open":                   anytls + "tfo: true",
		"HTTP UDP enabled":                       http + "udp: true",
		"HTTP TLS ALPN":                          http + "tls: true, alpn: [h2]",
		"HTTP TLS ECH":                           http + "tls: true, ech-opts: {enable: true, query-server-name: configs.example}",
		"nonexistent standalone ShadowTLS":       "type: shadow-tls, port: 443, password: fixture",
		"nonexistent standalone Naive":           "type: naive, port: 443, username: u, password: fixture",
	}
	for name, proxy := range tests {
		t.Run(name, func(t *testing.T) {
			body := "proxies: [{name: nonportable, server: edge.example, " + proxy + "}]"
			if servers, err := Parse([]byte(body)); err == nil {
				t.Fatalf("imported %d nonportable profiles", len(servers))
			}
		})
	}
}
