package subscription

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"math/big"
	"reflect"
	"testing"

	"github.com/sagernet/sing-box/option"
)

const (
	clashStreamTestID        = "96fc6b70-8794-4d7f-9544-47dbaa647b52"
	clashStreamTestUUID      = "  uuid: " + clashStreamTestID + "\n"
	clashStreamTestVMess     = clashStreamTestUUID + "  cipher: auto\n  alterId: 0\n"
	clashStreamTestTrojan    = "  password: 'pass: word'\n"
	clashStreamTestSS        = "  cipher: aes-128-gcm\n" + clashStreamTestTrojan
	clashStreamTestPublicKey = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
)

func clashStreamFeed(kind, fields string) []byte {
	return []byte("proxies:\n- name: stream\n  type: " + kind + "\n  server: 192.0.2.1\n  port: 443\n" + fields)
}

func parseClashStreamTest(t *testing.T, kind, fields string, options any) map[string]any {
	t.Helper()
	servers, err := Parse(clashStreamFeed(kind, fields))
	if err != nil || len(servers) != 1 {
		t.Fatalf("Parse() returned %d servers, err = %v", len(servers), err)
	}
	out, err := servers[0].ParseOutbound()
	if err != nil {
		t.Fatal(err)
	}
	// Use the pinned engine's option structs to catch mistyped or invented fields.
	raw := maps.Clone(out)
	delete(raw, "type")
	body, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(options); err != nil {
		t.Fatalf("engine options: %v", err)
	}
	return out
}

func TestClashStreamTransportMatrix(t *testing.T) {
	for _, protocol := range []struct {
		kind string
		auth string
	}{
		{"vless", clashStreamTestUUID},
		{"vmess", clashStreamTestVMess},
		{"trojan", clashStreamTestTrojan},
		{"ss", clashStreamTestSS},
	} {
		for _, transport := range []struct {
			name   string
			yaml   string
			engine string
		}{
			{"implicit TCP", "", ""},
			{"TCP", "  network: tcp\n", ""},
			{"WS", "  network: ws\n  ws-opts: {path: /socket}\n", "ws"},
			{"gRPC", "  network: grpc\n  grpc-opts: {grpc-service-name: link}\n", "grpc"},
			{"HTTP", "  network: http\n  http-opts: {path: [/tunnel]}\n", "http"},
			{"H2", "  network: h2\n  tls: true\n  h2-opts: {path: /h2, host: [cover.example]}\n", "http"},
		} {
			t.Run(protocol.kind+"/"+transport.name, func(t *testing.T) {
				fields := protocol.auth + transport.yaml
				if protocol.kind == "ss" && transport.engine != "" || protocol.kind == "trojan" && transport.engine == "http" {
					if _, err := Parse(clashStreamFeed(protocol.kind, fields)); err == nil {
						t.Fatal("imported unsupported protocol/transport pair")
					}
					return
				}
				kind := protocol.kind
				var opts any
				switch kind {
				case "vless":
					opts = new(option.VLESSOutboundOptions)
				case "vmess":
					opts = new(option.VMessOutboundOptions)
				case "trojan":
					opts = new(option.TrojanOutboundOptions)
				case "ss":
					kind = "shadowsocks"
					opts = new(option.ShadowsocksOutboundOptions)
				}
				out := parseClashStreamTest(t, protocol.kind, fields, opts)
				if out["type"] != kind || out["network"] != "tcp" {
					t.Fatalf("outbound type/network = %v/%v, want %s/tcp", out["type"], out["network"], kind)
				}
				wire, _ := out["transport"].(map[string]any)
				got, _ := wire["type"].(string)
				if got != transport.engine {
					t.Fatalf("transport = %q, want %q", got, transport.engine)
				}
				if trojan, ok := opts.(*option.TrojanOutboundOptions); ok {
					if trojan.Password != "pass: word" || trojan.TLS == nil || !trojan.TLS.Enabled {
						t.Fatal("Trojan password or required TLS was not preserved")
					}
				}
			})
		}
	}
}

func TestClashStreamVLESSReality(t *testing.T) {
	var opts option.VLESSOutboundOptions
	const fields = clashStreamTestUUID + `  flow: xtls-rprx-vision
  packet-encoding: xudp
  udp: true
  tls: true
  servername: cover.example
  client-fingerprint: chrome
  alpn: [h2, http/1.1]
  reality-opts:
    public-key: ` + clashStreamTestPublicKey + `
    short-id: 00123456
`
	parseClashStreamTest(t, "vless", fields, &opts)
	if opts.UUID != clashStreamTestID || opts.Flow != "xtls-rprx-vision" || opts.PacketEncoding == nil || *opts.PacketEncoding != "xudp" || !reflect.DeepEqual(opts.Network.Build(), []string{"tcp", "udp"}) {
		t.Fatalf("VLESS credentials/flow/UDP options were not preserved: %+v", opts)
	}
	if tls := opts.TLS; tls == nil || !tls.Enabled || tls.ServerName != "cover.example" || !reflect.DeepEqual([]string(tls.ALPN), []string{"h2", "http/1.1"}) ||
		tls.UTLS == nil || !tls.UTLS.Enabled || tls.UTLS.Fingerprint != "chrome" || tls.Reality == nil || !tls.Reality.Enabled ||
		tls.Reality.PublicKey != clashStreamTestPublicKey || tls.Reality.ShortID != "00123456" || tls.Reality.KeyShare != "classical" {
		t.Fatalf("TLS/REALITY options were not preserved: %+v", tls)
	}
}

func TestClashStreamVMessWebSocket(t *testing.T) {
	var opts option.VMessOutboundOptions
	parseClashStreamTest(t, "vmess", clashStreamTestUUID+`  cipher: chacha20-poly1305
  alterId: 7
  udp: true
  packet-encoding: packetaddr
  global-padding: true
  authenticated-length: true
  tls: true
  skip-cert-verify: true
  client-fingerprint: iOS
  network: ws
  ws-opts:
    path: /socket%20name?ed=1024
    headers: {host: cover.example, X-Example: test}
`, &opts)
	if opts.Security != "chacha20-poly1305" || opts.AlterId != 7 || opts.PacketEncoding != "packetaddr" || !opts.GlobalPadding || !opts.AuthenticatedLength {
		t.Fatalf("VMess protocol options were not preserved: %+v", opts)
	}
	if tls := opts.TLS; tls == nil || !tls.Insecure || tls.ServerName != "cover.example" || tls.UTLS == nil || tls.UTLS.Fingerprint != "ios" {
		t.Fatalf("WebSocket TLS options were not preserved: %+v", tls)
	}
	ws := opts.Transport.WebsocketOptions
	if ws.Path != "/socket%20name" || ws.MaxEarlyData != 1024 || ws.EarlyDataHeaderName != "Sec-WebSocket-Protocol" || ws.Headers.Build().Get("Host") != "cover.example" || ws.Headers.Build().Get("X-Example") != "test" {
		t.Fatalf("WebSocket options were not preserved: %+v", ws)
	}
}

func TestClashStreamInlineTLSOptions(t *testing.T) {
	const echWire = "AEn+DQBFKwAgACABWIHUGj4u+PIggYXcR5JF0gYk3dCRioBW8uJq9H4mKAAIAAEAAQABAANAEnB1YmxpYy50bHMtZWNoLmVkdgAA"
	private := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	template := &x509.Certificate{SerialNumber: big.NewInt(1)}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, private.Public(), private)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	fields := fmt.Sprintf("  tls: true\n  certificate: %q\n  private-key: %q\n  ech-opts: {enable: true, config: %s}\n", cert, key, echWire)
	var opts option.VLESSOutboundOptions
	parseClashStreamTest(t, "vless", clashStreamTestUUID+fields, &opts)
	if opts.TLS == nil || !reflect.DeepEqual([]string(opts.TLS.ClientCertificate), []string{string(cert)}) || !reflect.DeepEqual([]string(opts.TLS.ClientKey), []string{string(key)}) {
		t.Fatal("inline mTLS identity was not preserved")
	}
	ech := opts.TLS.ECH
	if ech == nil || !ech.Enabled || len(ech.Config) != 1 {
		t.Fatal("inline ECH config was not preserved")
	}
	block, rest := pem.Decode([]byte(ech.Config[0]))
	if block == nil || block.Type != "ECH CONFIGS" || len(rest) != 0 || base64.StdEncoding.EncodeToString(block.Bytes) != echWire {
		t.Fatal("inline ECH config was not wrapped for sing-box")
	}
}

func TestClashStreamTrojanGRPC(t *testing.T) {
	var opts option.TrojanOutboundOptions
	parseClashStreamTest(t, "trojan", clashStreamTestTrojan+`  udp: false
  sni: cover.example
  network: grpc
  grpc-opts:
    grpc-service-name: service
    ping-interval: 15
`, &opts)
	grpc := opts.Transport.GRPCOptions
	if grpc.ServiceName != "service" || grpc.IdleTimeout.Build().String() != "15s" || opts.TLS.ServerName != "cover.example" || !reflect.DeepEqual([]string(opts.TLS.ALPN), []string{"h2"}) || !reflect.DeepEqual(opts.Network.Build(), []string{"tcp"}) {
		t.Fatalf("gRPC options were not preserved: %+v, TLS = %+v, network = %v", grpc, opts.TLS, opts.Network.Build())
	}
}

func TestClashStreamGRPCDefaultService(t *testing.T) {
	var opts option.TrojanOutboundOptions
	parseClashStreamTest(t, "trojan", clashStreamTestTrojan+"  network: grpc\n", &opts)
	if opts.Transport == nil || opts.Transport.GRPCOptions.ServiceName != "GunService" {
		t.Fatal("gRPC omitted the default GunService path")
	}
}

func TestClashStreamHTTPOptions(t *testing.T) {
	var opts option.VLESSOutboundOptions
	parseClashStreamTest(t, "vless", clashStreamTestUUID+`  network: http
  http-opts:
    method: POST
    path: [/tunnel]
    headers:
      Host: [first.example, second.example]
      Connection: [keep-alive]
`, &opts)
	http := opts.Transport.HTTPOptions
	if http.Path != "/tunnel" || http.Method != "POST" || !reflect.DeepEqual([]string(http.Host), []string{"first.example", "second.example"}) || http.Headers.Build().Get("Connection") != "keep-alive" {
		t.Fatalf("HTTP options were not preserved: %+v", http)
	}
}

func TestClashStreamH2Options(t *testing.T) {
	var opts option.VLESSOutboundOptions
	parseClashStreamTest(t, "vless", clashStreamTestUUID+`  network: h2
  tls: true
  h2-opts: {path: /tunnel, host: [first.example, second.example]}
`, &opts)
	if tr := opts.Transport; tr == nil || tr.HTTPOptions.Path != "/tunnel" || !reflect.DeepEqual([]string(tr.HTTPOptions.Host), []string{"first.example", "second.example"}) {
		t.Fatalf("H2 options were not preserved: %+v", tr)
	}
}

func TestClashStreamHTTPUpgrade(t *testing.T) {
	var opts option.VLESSOutboundOptions
	parseClashStreamTest(t, "vless", clashStreamTestUUID+`  tls: true
  network: ws
  ws-opts:
    path: /s
    headers: {Host: cover.example}
    v2ray-http-upgrade: true
`, &opts)
	if tr := opts.Transport; tr == nil || tr.Type != "httpupgrade" || tr.HTTPUpgradeOptions.Host != "cover.example" || tr.HTTPUpgradeOptions.Path != "/s" || opts.TLS.ServerName != "cover.example" {
		t.Fatalf("HTTP upgrade was not preserved: transport=%+v TLS=%+v", tr, opts.TLS)
	}
	var trojan option.TrojanOutboundOptions
	parseClashStreamTest(t, "trojan", clashStreamTestTrojan+`  servername: cover.example
  network: ws
  ws-opts: {v2ray-http-upgrade: true}
`, &trojan)
	if tr := trojan.Transport; tr == nil || tr.Type != "httpupgrade" || tr.HTTPUpgradeOptions.Host != "cover.example" || trojan.TLS == nil || trojan.TLS.ServerName != "cover.example" {
		t.Fatalf("Trojan HTTP upgrade fallback was not preserved: transport=%+v TLS=%+v", tr, trojan.TLS)
	}
}

func TestClashStreamWSEarlyData(t *testing.T) {
	for _, tc := range []struct {
		name          string
		wsOpts        string
		transportType string
		maxEarlyData  uint32
		headerName    string
	}{
		{"enabled without header", "{max-early-data: 1024}", "ws", 1024, ""},
		{"enabled with custom header", "{max-early-data: 1024, early-data-header-name: X-Stream-Data}", "ws", 1024, "X-Stream-Data"},
		{"invalid header ignored when disabled", "{max-early-data: 0, early-data-header-name: 'Bad Header'}", "ws", 0, ""},
		{"HTTPUpgrade ignores invalid header when zero", "{v2ray-http-upgrade: true, max-early-data: 0, early-data-header-name: 'Bad Header'}", "httpupgrade", 0, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var opts option.VLESSOutboundOptions
			out := parseClashStreamTest(t, "vless", clashStreamTestUUID+"  network: ws\n  ws-opts: "+tc.wsOpts+"\n", &opts)
			tr := opts.Transport
			if tr == nil || tr.Type != tc.transportType {
				t.Fatalf("transport = %+v, want type %q", tr, tc.transportType)
			}
			wire, _ := out["transport"].(map[string]any)
			gotMax, hasMax := wire["max_early_data"]
			gotHeader, hasHeader := wire["early_data_header_name"]
			if hasMax != (tc.maxEarlyData != 0) || hasHeader != (tc.headerName != "") ||
				(hasMax && gotMax != tc.maxEarlyData) || (hasHeader && gotHeader != tc.headerName) {
				t.Fatalf("early data wire fields = max %v (present %v), header %v (present %v), want max %d header %q", gotMax, hasMax, gotHeader, hasHeader, tc.maxEarlyData, tc.headerName)
			}
			if tc.transportType == "ws" && (tr.WebsocketOptions.MaxEarlyData != tc.maxEarlyData || tr.WebsocketOptions.EarlyDataHeaderName != tc.headerName) {
				t.Fatalf("WS early data = %+v, want max=%d header=%q", tr.WebsocketOptions, tc.maxEarlyData, tc.headerName)
			}
		})
	}
}

func TestClashStreamUsesBareDefaultHost(t *testing.T) {
	var ws, upgrade option.VLESSOutboundOptions
	parseClashStreamTest(t, "vless", clashStreamTestUUID+"  tls: true\n  network: ws\n", &ws)
	parseClashStreamTest(t, "vless", clashStreamTestUUID+"  network: ws\n  ws-opts: {v2ray-http-upgrade: true}\n", &upgrade)
	if ws.Transport.WebsocketOptions.Headers.Build().Get("Host") != "192.0.2.1" || upgrade.Transport.HTTPUpgradeOptions.Host != "192.0.2.1" {
		t.Fatal("WS and HTTP Upgrade must default to the bare server host")
	}
}

func TestClashStreamTrojanWSHost(t *testing.T) {
	for _, tc := range []struct {
		name       string
		fields     string
		host       string
		serverName string
	}{
		{"sni", "  sni: cover.example\n  network: ws\n", "cover.example", "cover.example"},
		{"servername", "  servername: cover.example\n  network: ws\n", "cover.example", "cover.example"},
		{"bare server", "  network: ws\n", "192.0.2.1", "192.0.2.1"},
		{"explicit Host", "  sni: sni.example\n  network: ws\n  ws-opts: {headers: {Host: edge.example}}\n", "edge.example", "sni.example"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var opts option.TrojanOutboundOptions
			parseClashStreamTest(t, "trojan", clashStreamTestTrojan+tc.fields, &opts)
			tr := opts.Transport
			if tr == nil || tr.Type != "ws" || tr.WebsocketOptions.Headers.Build().Get("Host") != tc.host {
				t.Fatalf("Trojan WS transport = %+v, want Host %q", tr, tc.host)
			}
			if opts.TLS == nil || opts.TLS.ServerName != tc.serverName {
				t.Fatalf("Trojan TLS = %+v, want ServerName %q", opts.TLS, tc.serverName)
			}
		})
	}
}

func TestClashStreamKeepsValidEncryptionAndSkipsBadProfile(t *testing.T) {
	const prefix = "mlkem768x25519plus.native.0rtt"
	const valid = prefix + "." + clashStreamTestPublicKey
	var opts option.VLESSOutboundOptions
	parseClashStreamTest(t, "vless", clashStreamTestUUID+"  encryption: "+valid+"\n", &opts)
	if opts.Encryption != valid {
		t.Fatal("valid VLESS encryption was not retained")
	}
	invalid := string(clashStreamFeed("vless", clashStreamTestUUID+"  encryption: "+prefix+"\n"))
	servers, err := Parse([]byte(invalid + "- {name: Good, type: trojan, server: safe.example, port: 443, password: fixture}\n"))
	if err != nil || len(servers) != 1 || servers[0].Name != "Good" {
		t.Fatalf("malformed encryption must not break another server: %d profiles, %v", len(servers), err)
	}
}

func TestClashStreamShadowsocksUDPOverTCP(t *testing.T) {
	for _, tc := range []struct {
		name    string
		options string
		version uint8
	}{
		{"Mihomo default", "", 1},
		{"v2", "  udp-over-tcp-version: 2\n", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var opts option.ShadowsocksOutboundOptions
			parseClashStreamTest(t, "ss", clashStreamTestSS+"  udp: true\n  udp-over-tcp: true\n"+tc.options, &opts)
			if opts.Method != "aes-128-gcm" || opts.Password != "pass: word" || !reflect.DeepEqual(opts.Network.Build(), []string{"tcp", "udp"}) || opts.UDPOverTCP == nil || !opts.UDPOverTCP.Enabled || opts.UDPOverTCP.Version != tc.version {
				t.Fatalf("Shadowsocks method/password/UDP options were not preserved: %+v", opts)
			}
		})
	}
}

func TestClashStreamShadowsocks2022(t *testing.T) {
	const psk = "AQEBAQEBAQEBAQEBAQEBAQ=="
	var opts option.ShadowsocksOutboundOptions
	parseClashStreamTest(t, "ss", "  cipher: 2022-blake3-aes-128-gcm\n  password: "+psk+"\n", &opts)
	if opts.Method != "2022-blake3-aes-128-gcm" || opts.Password != psk {
		t.Fatal("Shadowsocks 2022 did not preserve the PSK")
	}
}

func TestClashStreamRejectsUnrepresentableOptions(t *testing.T) {
	for _, tc := range []struct {
		name   string
		kind   string
		fields string
	}{
		{"missing UUID", "vless", "  tls: true\n"},
		{"unsupported flow", "vless", clashStreamTestUUID + "  flow: xtls-rprx-direct\n  tls: true\n"},
		{"Vision without TLS", "vless", clashStreamTestUUID + "  flow: xtls-rprx-vision\n"},
		{"unsupported packet encoding", "vless", clashStreamTestUUID + "  packet-encoding: unsupported\n"},
		{"REALITY without TLS", "vless", clashStreamTestUUID + "  reality-opts: {public-key: " + clashStreamTestPublicKey + "}\n"},
		{"invalid REALITY short ID", "vless", clashStreamTestUUID + "  tls: true\n  reality-opts: {public-key: " + clashStreamTestPublicKey + ", short-id: f}\n"},
		{"certificate fingerprint is not an SPKI pin", "vmess", clashStreamTestVMess + "  tls: true\n  fingerprint: abcd\n"},
		{"client certificate from files", "trojan", clashStreamTestTrojan + "  certificate: cert.pem\n  private-key: key.pem\n"},
		{"TLS HTTP is not H2", "vmess", clashStreamTestVMess + "  tls: true\n  network: http\n  http-opts: {path: [/one]}\n"},
		{"H2 without TLS", "vmess", clashStreamTestVMess + "  network: h2\n"},
		{"HTTP random path", "vmess", clashStreamTestVMess + "  network: http\n  http-opts: {path: [/one, /two]}\n"},
		{"HTTPUpgrade fast open", "vless", clashStreamTestUUID + "  network: ws\n  ws-opts: {v2ray-http-upgrade: true, v2ray-http-upgrade-fast-open: true}\n"},
		{"HTTPUpgrade early data", "vless", clashStreamTestUUID + "  network: ws\n  ws-opts: {v2ray-http-upgrade: true, max-early-data: 1024}\n"},
		{"WS invalid early-data header", "vless", clashStreamTestUUID + "  network: ws\n  ws-opts: {max-early-data: 1024, early-data-header-name: 'Bad Header'}\n"},
		{"WS wire query", "vless", clashStreamTestUUID + "  network: ws\n  ws-opts: {path: '/socket?ed=1024&trace=1'}\n"},
		{"custom gRPC agent", "trojan", clashStreamTestTrojan + "  network: grpc\n  grpc-opts: {grpc-user-agent: custom}\n"},
		{"Trojan-Go SS encryption", "trojan", clashStreamTestTrojan + "  ss-opts: {enabled: true, method: aes-128-gcm, password: secret}\n"},
		{"Trojan without TLS", "trojan", clashStreamTestTrojan + "  tls: false\n"},
		{"Trojan WS conflicting TLS names", "trojan", clashStreamTestTrojan + "  sni: one.example\n  servername: two.example\n  network: ws\n"},
		{"SS plugin", "ss", clashStreamTestSS + "  plugin: obfs\n  plugin-opts: {mode: tls}\n"},
		{"SS plugin options alone", "ss", clashStreamTestSS + "  plugin-opts: {mode: tls}\n"},
		{"SS unknown UoT version", "ss", clashStreamTestSS + "  udp: true\n  udp-over-tcp: true\n  udp-over-tcp-version: 3\n"},
		{"SS engine-incompatible cipher", "ss", clashStreamTestTrojan + "  cipher: aes-128-ccm\n"},
		{"SS 2022 malformed PSK", "ss", clashStreamTestTrojan + "  cipher: 2022-blake3-aes-128-gcm\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse(clashStreamFeed(tc.kind, tc.fields)); err == nil {
				t.Fatal("imported an entry whose connection options cannot be preserved")
			}
		})
	}
}
