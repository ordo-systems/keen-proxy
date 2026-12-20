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
	"testing"

	"github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
	require.NoError(t, err)
	require.Len(t, servers, 1)
	out, err := servers[0].ParseOutbound()
	require.NoError(t, err)
	// Use the pinned engine's option structs to catch mistyped or invented fields.
	raw := maps.Clone(out)
	delete(raw, "type")
	body, err := json.Marshal(raw)
	require.NoError(t, err)
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	require.NoError(t, decoder.Decode(options), "engine options")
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
					_, err := Parse(clashStreamFeed(protocol.kind, fields))
					require.Error(t, err, "imported unsupported protocol/transport pair")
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
				assert.Equal(t, kind, out["type"])
				assert.Equal(t, "tcp", out["network"])
				wire, _ := out["transport"].(map[string]any)
				got, _ := wire["type"].(string)
				assert.Equal(t, transport.engine, got)
				if trojan, ok := opts.(*option.TrojanOutboundOptions); ok {
					assert.Equal(t, "pass: word", trojan.Password, "Trojan password was not preserved")
					require.NotNil(t, trojan.TLS, "Trojan required TLS was not preserved")
					assert.True(t, trojan.TLS.Enabled, "Trojan required TLS was not preserved")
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
	assert.Equal(t, clashStreamTestID, opts.UUID)
	assert.Equal(t, "xtls-rprx-vision", opts.Flow)
	require.NotNil(t, opts.PacketEncoding)
	assert.Equal(t, "xudp", *opts.PacketEncoding)
	assert.Equal(t, []string{"tcp", "udp"}, opts.Network.Build())

	tls := opts.TLS
	require.NotNil(t, tls)
	assert.True(t, tls.Enabled)
	assert.Equal(t, "cover.example", tls.ServerName)
	assert.Equal(t, []string{"h2", "http/1.1"}, []string(tls.ALPN))
	require.NotNil(t, tls.UTLS)
	assert.True(t, tls.UTLS.Enabled)
	assert.Equal(t, "chrome", tls.UTLS.Fingerprint)
	require.NotNil(t, tls.Reality)
	assert.True(t, tls.Reality.Enabled)
	assert.Equal(t, clashStreamTestPublicKey, tls.Reality.PublicKey)
	assert.Equal(t, "00123456", tls.Reality.ShortID)
	assert.Equal(t, "classical", tls.Reality.KeyShare)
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
	assert.Equal(t, "chacha20-poly1305", opts.Security)
	assert.Equal(t, 7, opts.AlterId)
	assert.Equal(t, "packetaddr", opts.PacketEncoding)
	assert.True(t, opts.GlobalPadding)
	assert.True(t, opts.AuthenticatedLength)

	tls := opts.TLS
	require.NotNil(t, tls)
	assert.True(t, tls.Insecure)
	assert.Equal(t, "cover.example", tls.ServerName)
	require.NotNil(t, tls.UTLS)
	assert.Equal(t, "ios", tls.UTLS.Fingerprint)

	require.NotNil(t, opts.Transport)
	ws := opts.Transport.WebsocketOptions
	assert.Equal(t, "/socket%20name", ws.Path)
	assert.Equal(t, uint32(1024), ws.MaxEarlyData)
	assert.Equal(t, "Sec-WebSocket-Protocol", ws.EarlyDataHeaderName)
	assert.Equal(t, "cover.example", ws.Headers.Build().Get("Host"))
	assert.Equal(t, "test", ws.Headers.Build().Get("X-Example"))
}

func TestClashStreamInlineTLSOptions(t *testing.T) {
	const echWire = "AEn+DQBFKwAgACABWIHUGj4u+PIggYXcR5JF0gYk3dCRioBW8uJq9H4mKAAIAAEAAQABAANAEnB1YmxpYy50bHMtZWNoLmVkdgAA"
	private := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	template := &x509.Certificate{SerialNumber: big.NewInt(1)}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, private.Public(), private)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(private)
	require.NoError(t, err)
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	fields := fmt.Sprintf("  tls: true\n  certificate: %q\n  private-key: %q\n  ech-opts: {enable: true, config: %s}\n", cert, key, echWire)
	var opts option.VLESSOutboundOptions
	parseClashStreamTest(t, "vless", clashStreamTestUUID+fields, &opts)
	require.NotNil(t, opts.TLS, "inline mTLS identity was not preserved")
	assert.Equal(t, []string{string(cert)}, []string(opts.TLS.ClientCertificate), "inline mTLS identity was not preserved")
	assert.Equal(t, []string{string(key)}, []string(opts.TLS.ClientKey), "inline mTLS identity was not preserved")
	ech := opts.TLS.ECH
	require.NotNil(t, ech, "inline ECH config was not preserved")
	assert.True(t, ech.Enabled, "inline ECH config was not preserved")
	require.Len(t, ech.Config, 1, "inline ECH config was not preserved")
	block, rest := pem.Decode([]byte(ech.Config[0]))
	require.NotNil(t, block, "inline ECH config was not wrapped for sing-box")
	assert.Equal(t, "ECH CONFIGS", block.Type, "inline ECH config was not wrapped for sing-box")
	assert.Empty(t, rest, "inline ECH config was not wrapped for sing-box")
	assert.Equal(t, echWire, base64.StdEncoding.EncodeToString(block.Bytes), "inline ECH config was not wrapped for sing-box")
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
	require.NotNil(t, opts.Transport)
	grpc := opts.Transport.GRPCOptions
	assert.Equal(t, "service", grpc.ServiceName)
	assert.Equal(t, "15s", grpc.IdleTimeout.Build().String())
	require.NotNil(t, opts.TLS)
	assert.Equal(t, "cover.example", opts.TLS.ServerName)
	assert.Equal(t, []string{"h2"}, []string(opts.TLS.ALPN))
	assert.Equal(t, []string{"tcp"}, opts.Network.Build())
}

func TestClashStreamGRPCDefaultService(t *testing.T) {
	var opts option.TrojanOutboundOptions
	parseClashStreamTest(t, "trojan", clashStreamTestTrojan+"  network: grpc\n", &opts)
	require.NotNil(t, opts.Transport, "gRPC omitted the default GunService path")
	assert.Equal(t, "GunService", opts.Transport.GRPCOptions.ServiceName, "gRPC omitted the default GunService path")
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
	require.NotNil(t, opts.Transport)
	http := opts.Transport.HTTPOptions
	assert.Equal(t, "/tunnel", http.Path)
	assert.Equal(t, "POST", http.Method)
	assert.Equal(t, []string{"first.example", "second.example"}, []string(http.Host))
	assert.Equal(t, "keep-alive", http.Headers.Build().Get("Connection"))
}

func TestClashStreamH2Options(t *testing.T) {
	var opts option.VLESSOutboundOptions
	parseClashStreamTest(t, "vless", clashStreamTestUUID+`  network: h2
  tls: true
  h2-opts: {path: /tunnel, host: [first.example, second.example]}
`, &opts)
	tr := opts.Transport
	require.NotNil(t, tr)
	assert.Equal(t, "/tunnel", tr.HTTPOptions.Path)
	assert.Equal(t, []string{"first.example", "second.example"}, []string(tr.HTTPOptions.Host))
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
	tr := opts.Transport
	require.NotNil(t, tr)
	assert.Equal(t, "httpupgrade", tr.Type)
	assert.Equal(t, "cover.example", tr.HTTPUpgradeOptions.Host)
	assert.Equal(t, "/s", tr.HTTPUpgradeOptions.Path)
	require.NotNil(t, opts.TLS)
	assert.Equal(t, "cover.example", opts.TLS.ServerName)

	var trojan option.TrojanOutboundOptions
	parseClashStreamTest(t, "trojan", clashStreamTestTrojan+`  servername: cover.example
  network: ws
  ws-opts: {v2ray-http-upgrade: true}
`, &trojan)
	tr = trojan.Transport
	require.NotNil(t, tr)
	assert.Equal(t, "httpupgrade", tr.Type)
	assert.Equal(t, "cover.example", tr.HTTPUpgradeOptions.Host)
	require.NotNil(t, trojan.TLS)
	assert.Equal(t, "cover.example", trojan.TLS.ServerName)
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
			require.NotNil(t, tr)
			require.Equal(t, tc.transportType, tr.Type)
			wire, _ := out["transport"].(map[string]any)
			gotMax, hasMax := wire["max_early_data"]
			gotHeader, hasHeader := wire["early_data_header_name"]
			assert.Equal(t, tc.maxEarlyData != 0, hasMax)
			assert.Equal(t, tc.headerName != "", hasHeader)
			if hasMax {
				assert.Equal(t, tc.maxEarlyData, gotMax)
			}
			if hasHeader {
				assert.Equal(t, tc.headerName, gotHeader)
			}
			if tc.transportType == "ws" {
				assert.Equal(t, tc.maxEarlyData, tr.WebsocketOptions.MaxEarlyData)
				assert.Equal(t, tc.headerName, tr.WebsocketOptions.EarlyDataHeaderName)
			}
		})
	}
}

func TestClashStreamUsesBareDefaultHost(t *testing.T) {
	var ws, upgrade option.VLESSOutboundOptions
	parseClashStreamTest(t, "vless", clashStreamTestUUID+"  tls: true\n  network: ws\n", &ws)
	parseClashStreamTest(t, "vless", clashStreamTestUUID+"  network: ws\n  ws-opts: {v2ray-http-upgrade: true}\n", &upgrade)
	assert.Equal(t, "192.0.2.1", ws.Transport.WebsocketOptions.Headers.Build().Get("Host"), "WS must default to the bare server host")
	assert.Equal(t, "192.0.2.1", upgrade.Transport.HTTPUpgradeOptions.Host, "HTTP Upgrade must default to the bare server host")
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
			require.NotNil(t, tr)
			assert.Equal(t, "ws", tr.Type)
			assert.Equal(t, tc.host, tr.WebsocketOptions.Headers.Build().Get("Host"))
			require.NotNil(t, opts.TLS)
			assert.Equal(t, tc.serverName, opts.TLS.ServerName)
		})
	}
}

func TestClashStreamKeepsValidEncryptionAndSkipsBadProfile(t *testing.T) {
	const prefix = "mlkem768x25519plus.native.0rtt"
	const valid = prefix + "." + clashStreamTestPublicKey
	var opts option.VLESSOutboundOptions
	parseClashStreamTest(t, "vless", clashStreamTestUUID+"  encryption: "+valid+"\n", &opts)
	assert.Equal(t, valid, opts.Encryption, "valid VLESS encryption was not retained")
	invalid := string(clashStreamFeed("vless", clashStreamTestUUID+"  encryption: "+prefix+"\n"))
	servers, err := Parse([]byte(invalid + "- {name: Good, type: trojan, server: safe.example, port: 443, password: fixture}\n"))
	require.NoError(t, err, "malformed encryption must not break another server")
	require.Len(t, servers, 1, "malformed encryption must not break another server")
	assert.Equal(t, "Good", servers[0].Name, "malformed encryption must not break another server")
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
			assert.Equal(t, "aes-128-gcm", opts.Method)
			assert.Equal(t, "pass: word", opts.Password)
			assert.Equal(t, []string{"tcp", "udp"}, opts.Network.Build())
			require.NotNil(t, opts.UDPOverTCP)
			assert.True(t, opts.UDPOverTCP.Enabled)
			assert.Equal(t, tc.version, opts.UDPOverTCP.Version)
		})
	}
}

func TestClashStreamShadowsocks2022(t *testing.T) {
	const psk = "AQEBAQEBAQEBAQEBAQEBAQ=="
	var opts option.ShadowsocksOutboundOptions
	parseClashStreamTest(t, "ss", "  cipher: 2022-blake3-aes-128-gcm\n  password: "+psk+"\n", &opts)
	assert.Equal(t, "2022-blake3-aes-128-gcm", opts.Method, "Shadowsocks 2022 did not preserve the method")
	assert.Equal(t, psk, opts.Password, "Shadowsocks 2022 did not preserve the PSK")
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
			_, err := Parse(clashStreamFeed(tc.kind, tc.fields))
			require.Error(t, err, "imported an entry whose connection options cannot be preserved")
		})
	}
}
