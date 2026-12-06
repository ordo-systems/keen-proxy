package subscription

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing-box/common/grpcname"
	vlessencryption "github.com/sagernet/sing-box/protocol/vless/encryption"
	"golang.org/x/net/http/httpguts"
	"gopkg.in/yaml.v3"
)

// clashTLSFields contains TLS options shared by the Clash client protocols.
// Outbound fields that could read files must never be populated by a feed.
type clashTLSFields struct {
	SNI            string
	ServerName     string
	ALPN           []string
	SkipCertVerify bool   `yaml:"skip-cert-verify"`
	NameCertVerify string `yaml:"name-cert-verify"`
	Fingerprint    string // Full-certificate pin, not a uTLS fingerprint or SPKI pin.
	Certificate    string
	PrivateKey     string    `yaml:"private-key"`
	ECHOpts        yaml.Node `yaml:"ech-opts"`
	ShadowTLSOpts  yaml.Node `yaml:"shadow-tls-opts"`
	RestlsOpts     yaml.Node `yaml:"restls-opts"`
	JLSOpts        yaml.Node `yaml:"jls-opts"`
	TLSMirrorOpts  yaml.Node `yaml:"tlsmirror-opts"`
}

func (o *clashTLSFields) outbound(enabled bool, fallbackSNI string) (map[string]any, bool) {
	if o.Fingerprint != "" || o.NameCertVerify != "" || (o.SNI != "" && o.ServerName != "" && o.SNI != o.ServerName) ||
		!clashStreamEmpty(&o.ShadowTLSOpts) || !clashStreamEmpty(&o.RestlsOpts) || !clashStreamEmpty(&o.JLSOpts) || !clashStreamEmpty(&o.TLSMirrorOpts) {
		return nil, false
	}
	var ech map[string]any
	if !clashStreamEmpty(&o.ECHOpts) {
		var ok bool
		ech, ok = clashStreamECH(&o.ECHOpts)
		if !ok {
			return nil, false
		}
	}
	if !enabled {
		return nil, o.SNI == "" && o.ServerName == "" && len(o.ALPN) == 0 && !o.SkipCertVerify && o.Certificate == "" && o.PrivateKey == "" && ech == nil
	}
	sni := o.ServerName
	if sni == "" {
		sni = o.SNI
	}
	if sni == "" {
		sni = fallbackSNI
	}
	out := map[string]any{"enabled": true, "server_name": sni}
	if len(o.ALPN) != 0 {
		for _, protocol := range o.ALPN {
			if len(protocol) == 0 || len(protocol) > 255 {
				return nil, false
			}
		}
		out["alpn"] = o.ALPN
	}
	if o.SkipCertVerify {
		out["insecure"] = true
	}
	if o.Certificate != "" || o.PrivateKey != "" {
		if _, err := tls.X509KeyPair([]byte(o.Certificate), []byte(o.PrivateKey)); err != nil {
			return nil, false
		}
		out["client_certificate"] = []string{o.Certificate}
		out["client_key"] = []string{o.PrivateKey}
	}
	if ech != nil {
		out["ech"] = ech
	}
	return out, true
}

func clashStreamECH(node *yaml.Node) (map[string]any, bool) {
	var o struct {
		Enable          bool
		Config          string
		QueryServerName string `yaml:"query-server-name"`
	}
	if !clashStreamKeys(node, "enable", "config", "query-server-name") || node.Decode(&o) != nil {
		return nil, false
	}
	if !o.Enable {
		return nil, true
	}
	out := map[string]any{"enabled": true}
	if o.Config != "" {
		data, err := base64.StdEncoding.DecodeString(o.Config)
		if err != nil || len(data) < 3 || int(binary.BigEndian.Uint16(data)) != len(data)-2 {
			return nil, false
		}
		out["config"] = []string{string(pem.EncodeToMemory(&pem.Block{Type: "ECH CONFIGS", Bytes: data}))}
	} else if o.QueryServerName != "" {
		out["query_server_name"] = o.QueryServerName
	}
	return out, true
}

func clashClientFingerprint(raw string) (string, bool) {
	fingerprint := strings.ToLower(raw)
	switch fingerprint {
	case "", "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random":
		return fingerprint, true
	default:
		return "", false
	}
}

type clashStreamOptions struct {
	clashTLSFields      `yaml:",inline"`
	UUID                string
	Password            string
	Cipher              string
	AlterID             int  `yaml:"alterid"`
	GlobalPadding       bool `yaml:"global-padding"`
	AuthenticatedLength bool `yaml:"authenticated-length"`
	Flow                string
	Encryption          string
	UDP                 bool
	PacketEncoding      string `yaml:"packet-encoding"`
	PacketAddr          bool   `yaml:"packet-addr"`
	XUDP                bool
	UDPOverTCP          bool `yaml:"udp-over-tcp"`
	UDPOverTCPVersion   int  `yaml:"udp-over-tcp-version"`
	Plugin              string
	PluginOpts          yaml.Node              `yaml:"plugin-opts"`
	TrojanSS            struct{ Enabled bool } `yaml:"ss-opts"`
	TLS                 *bool
	ClientFingerprint   string    `yaml:"client-fingerprint"`
	RealityOpts         yaml.Node `yaml:"reality-opts"`
	Network             string
	WSOpts              yaml.Node `yaml:"ws-opts"`
	GRPCOpts            yaml.Node `yaml:"grpc-opts"`
	HTTPOpts            yaml.Node `yaml:"http-opts"`
	H2Opts              yaml.Node `yaml:"h2-opts"`
}

// clashConvertStream preserves the wire protocol and never forwards raw Clash
// option maps. The common subscription allowlist runs after conversion.
func clashConvertStream(kind string, node *yaml.Node, out map[string]any) bool {
	switch kind {
	case "vless", "vmess", "trojan", "ss":
	default:
		return false
	}
	var o clashStreamOptions
	if node.Decode(&o) != nil || o.Plugin != "" || !clashStreamEmpty(&o.PluginOpts) || o.TrojanSS.Enabled {
		return false
	}
	tlsEnabled := kind == "trojan"
	if o.TLS != nil {
		tlsEnabled = *o.TLS
	}
	if (kind == "trojan" && !tlsEnabled) || (kind == "ss" && tlsEnabled) {
		return false
	}
	if !o.protocol(kind, tlsEnabled, out) {
		return false
	}
	if !o.UDP {
		out["network"] = "tcp" // Mihomo disables UDP by default for these protocols.
	}

	server, _ := out["server"].(string)
	transport, wsHost, ok := o.transport(kind, tlsEnabled)
	if !ok {
		return false
	}
	if o.Network == "ws" && wsHost == "" {
		// Mihomo fills Request.Host separately from the dial authority, so
		// the default Host does not include the server's port.
		host := server
		if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
			host = "[" + host + "]"
		}
		if !httpguts.ValidHostHeader(host) {
			return false
		}
		if transport["type"] == "httpupgrade" {
			transport["host"] = host
		} else {
			headers, _ := transport["headers"].(map[string]string)
			if headers == nil {
				headers = make(map[string]string, 1)
				transport["headers"] = headers
			}
			headers["Host"] = host
		}
	}
	if o.Network == "ws" && kind != "trojan" && wsHost != "" {
		server = wsHost // VMess/VLESS use the WebSocket Host as SNI when unset.
	}
	tlsOptions, ok := o.tls(kind, tlsEnabled, server)
	if !ok {
		return false
	}
	if transport != nil {
		out["transport"] = transport
	}
	if tlsOptions != nil {
		out["tls"] = tlsOptions
	}
	return true
}

func (o *clashStreamOptions) protocol(kind string, tlsEnabled bool, out map[string]any) bool {
	switch kind {
	case "vless", "vmess":
		if o.UUID == "" || !o.packetEncoding(kind, out) {
			return false
		}
		out["uuid"] = o.UUID
		if kind == "vless" {
			if o.Flow != "" {
				// Vision requires access to the underlying TLS stream.
				if o.Flow != "xtls-rprx-vision" || !tlsEnabled || !clashRawTCP(o.Network) {
					return false
				}
				out["flow"] = o.Flow
			}
			if encryption := strings.TrimSpace(o.Encryption); encryption != "" && encryption != "none" {
				if !validClashVLESSEncryption(encryption) {
					return false
				}
				out["encryption"] = encryption
			}
			return true
		}
		cipher := strings.ToLower(o.Cipher)
		switch cipher {
		case "auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305", "aes-128-cfb":
		default:
			return false
		}
		if o.AlterID < 0 {
			return false
		}
		out["security"] = cipher
		if o.AlterID != 0 {
			out["alter_id"] = o.AlterID
		}
		if o.GlobalPadding {
			out["global_padding"] = true
		}
		if o.AuthenticatedLength {
			out["authenticated_length"] = true
		}
	case "trojan":
		if o.Password == "" {
			return false
		}
		out["password"] = o.Password
	case "ss":
		if !clashShadowsocksPassword(o.Cipher, o.Password) || o.UDPOverTCPVersion < 0 || o.UDPOverTCPVersion > 2 {
			return false
		}
		out["type"] = "shadowsocks"
		out["method"] = o.Cipher
		if o.Password != "" {
			out["password"] = o.Password
		}
		if o.UDPOverTCP && o.UDP {
			version := o.UDPOverTCPVersion
			if version == 0 {
				version = 1 // Mihomo defaults to legacy UoT; sing-box's boolean means v2.
			}
			out["udp_over_tcp"] = map[string]any{"enabled": true, "version": version}
		}
	}
	return true
}

// Accept the engine's keyed profile without custom padding. Validate the keys
// using its initializer so one invalid profile does not break a later Apply.
func validClashVLESSEncryption(raw string) bool {
	parts := strings.SplitN(raw, ".", 4)
	if len(parts) != 4 || parts[0] != "mlkem768x25519plus" ||
		(parts[1] != "native" && parts[1] != "xorpub" && parts[1] != "random") ||
		(parts[2] != "0rtt" && parts[2] != "1rtt") {
		return false
	}
	var keys [][]byte
	for segment := range strings.SplitSeq(parts[3], ".") {
		segment = strings.TrimSpace(segment)
		if len(keys) == 8 || (len(segment) != base64.RawURLEncoding.EncodedLen(32) && len(segment) != base64.RawURLEncoding.EncodedLen(1184)) {
			return false
		}
		key, err := base64.RawURLEncoding.DecodeString(segment)
		if err != nil {
			return false
		}
		keys = append(keys, key)
	}
	var client vlessencryption.ClientInstance
	return client.Init(keys, 0, 0, "") == nil
}

func (o *clashStreamOptions) packetEncoding(kind string, out map[string]any) bool {
	encoding := o.PacketEncoding
	switch encoding {
	case "packetaddr", "packet":
		encoding = "packetaddr"
	case "", "xudp":
	default:
		return false
	}
	// Mihomo VLESS defaults to XUDP unless packet addressing was requested.
	// VMess defaults to raw packets and gives XUDP precedence.
	if kind == "vless" {
		if encoding == "packetaddr" || o.PacketAddr && !o.XUDP {
			encoding = "packetaddr"
		} else {
			encoding = "xudp"
		}
	} else if o.XUDP || encoding == "xudp" {
		encoding = "xudp"
	} else if o.PacketAddr {
		encoding = "packetaddr"
	}
	if encoding != "" {
		out["packet_encoding"] = encoding
	}
	return true
}

// Restrict ciphers to the pinned sing-box Shadowsocks outbound schema.
func clashShadowsocksPassword(method, password string) bool {
	var keySize int
	switch method {
	case "none":
		return true
	case "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
		"aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "aes-128-cfb", "aes-192-cfb", "aes-256-cfb", "rc4-md5", "chacha20-ietf", "xchacha20":
		return password != ""
	case "2022-blake3-aes-128-gcm":
		keySize = 16
	case "2022-blake3-aes-256-gcm":
		keySize = 32
	case "2022-blake3-chacha20-poly1305":
		if strings.Contains(password, ":") {
			return false // Chacha20 SS2022 does not support identity PSKs.
		}
		keySize = 32
	default:
		return false
	}
	for key := range strings.SplitSeq(password, ":") {
		data, err := base64.StdEncoding.DecodeString(key)
		if err != nil || len(data) != keySize {
			return false
		}
	}
	return true
}

func (o *clashStreamOptions) tls(kind string, enabled bool, defaultName string) (map[string]any, bool) {
	fingerprint, ok := clashClientFingerprint(o.ClientFingerprint)
	if !ok || (!enabled && fingerprint != "") {
		return nil, false
	}
	var reality map[string]any
	if !clashStreamEmpty(&o.RealityOpts) {
		if !enabled || o.Network == "ws" {
			return nil, false // Mihomo's WebSocket handshake does not use REALITY.
		}
		reality, ok = clashStreamReality(&o.RealityOpts)
		if !ok {
			return nil, false
		}
		if fingerprint == "" {
			fingerprint = "chrome"
		}
	}
	out, ok := o.clashTLSFields.outbound(enabled, defaultName)
	if !ok || out == nil {
		return out, ok
	}
	// These transports select their own ALPN in Mihomo.
	switch o.Network {
	case "grpc", "h2":
		out["alpn"] = []string{"h2"}
	case "ws":
		if kind != "trojan" || o.ALPN == nil {
			out["alpn"] = []string{"http/1.1"}
		} else if len(o.ALPN) == 0 {
			return nil, false // The engine would replace an explicitly empty ALPN list.
		}
	default:
		if kind == "trojan" && o.ALPN == nil {
			out["alpn"] = []string{"h2", "http/1.1"}
		}
	}
	if fingerprint != "" {
		out["utls"] = map[string]any{"enabled": true, "fingerprint": fingerprint}
	}
	if reality != nil {
		if out["ech"] != nil || out["client_certificate"] != nil {
			return nil, false
		}
		out["reality"] = reality
	}
	return out, true
}

func clashStreamReality(node *yaml.Node) (map[string]any, bool) {
	var o struct {
		PublicKey          string `yaml:"public-key"`
		ShortID            string `yaml:"short-id"`
		SupportHybridShare bool   `yaml:"support-x25519mlkem768"`
	}
	if !clashStreamKeys(node, "public-key", "short-id", "support-x25519mlkem768") || node.Decode(&o) != nil || len(o.ShortID) > 16 {
		return nil, false
	}
	key, err := base64.RawURLEncoding.DecodeString(o.PublicKey)
	if err != nil || len(key) != 32 {
		return nil, false
	}
	if _, err := hex.DecodeString(o.ShortID); err != nil {
		return nil, false
	}
	out := map[string]any{"enabled": true, "public_key": o.PublicKey, "short_id": o.ShortID}
	if !o.SupportHybridShare {
		out["key_share"] = "classical"
	}
	return out, true
}

func clashRawTCP(network string) bool {
	return network == "" || network == "tcp" || network == "raw"
}

func (o *clashStreamOptions) transport(kind string, tlsEnabled bool) (map[string]any, string, bool) {
	if clashRawTCP(o.Network) {
		return nil, "", true
	}
	if kind == "ss" {
		return nil, "", false
	}
	switch o.Network {
	case "ws":
		return clashStreamWebSocket(&o.WSOpts, kind == "trojan", o.SNI, o.ServerName)
	case "grpc":
		out, ok := clashStreamGRPC(&o.GRPCOpts)
		return out, "", ok
	case "http":
		if tlsEnabled || kind == "trojan" {
			return nil, "", false // With TLS, sing-box http uses H2, not Clash's HTTP/1.1 disguise.
		}
		out, ok := clashStreamHTTP(&o.HTTPOpts)
		return out, "", ok
	case "h2":
		if !tlsEnabled || kind == "trojan" {
			return nil, "", false // sing-box's HTTP transport cannot use cleartext H2.
		}
		out, ok := clashStreamH2(&o.H2Opts)
		return out, "", ok
	default:
		return nil, "", false
	}
}

func clashStreamWebSocket(node *yaml.Node, trojan bool, sni, serverName string) (map[string]any, string, bool) {
	var o struct {
		Path       string
		Headers    map[string]string
		EarlyData  uint32 `yaml:"max-early-data"`
		DataHeader string `yaml:"early-data-header-name"`
		Upgrade    bool   `yaml:"v2ray-http-upgrade"`
		FastOpen   bool   `yaml:"v2ray-http-upgrade-fast-open"`
	}
	if !clashStreamKeys(node, "path", "headers", "max-early-data", "early-data-header-name", "v2ray-http-upgrade", "v2ray-http-upgrade-fast-open") ||
		(node.Kind != 0 && node.Decode(&o) != nil) || o.FastOpen {
		return nil, "", false
	}
	path, err := url.Parse(o.Path)
	if err != nil || path.IsAbs() || path.Host != "" || path.Fragment != "" {
		return nil, "", false
	}
	// The engine builds the request from URL.Path; it cannot send RawQuery.
	// Mihomo's ed is an early-data setting, not a forwarded query parameter.
	if path.RawQuery != "" || path.ForceQuery {
		query, err := url.ParseQuery(path.RawQuery)
		if err != nil || len(query) != 1 || len(query["ed"]) != 1 {
			return nil, "", false
		}
		n, err := strconv.ParseUint(query["ed"][0], 10, 31)
		if err != nil {
			return nil, "", false
		}
		o.EarlyData = uint32(n)
		o.DataHeader = "Sec-WebSocket-Protocol"
	}
	// The engine compares early data against a native int on 32-bit routers.
	if o.EarlyData > math.MaxInt32 {
		return nil, "", false
	}
	out := map[string]any{"type": "ws"}
	if escaped := (&url.URL{Path: path.Path}).EscapedPath(); escaped != "" {
		out["path"] = escaped
	}
	headers := make(map[string]string, len(o.Headers))
	for name, value := range o.Headers {
		if !httpguts.ValidHeaderFieldName(name) || !httpguts.ValidHeaderFieldValue(value) {
			return nil, "", false
		}
		name = http.CanonicalHeaderKey(name)
		if _, exists := headers[name]; exists {
			return nil, "", false
		}
		headers[name] = value
	}
	host := headers["Host"]
	if host == "" && trojan {
		host = sni
		if host == "" {
			host = serverName
		}
		if host != "" {
			headers["Host"] = host
		}
	}
	if host != "" && !httpguts.ValidHostHeader(host) {
		return nil, "", false
	}
	if o.Upgrade {
		if o.EarlyData != 0 {
			return nil, "", false
		}
		out["type"] = "httpupgrade"
		if host != "" {
			out["host"] = host
		}
		delete(headers, "Host")
	} else if o.EarlyData != 0 {
		if o.DataHeader != "" && !httpguts.ValidHeaderFieldName(o.DataHeader) {
			return nil, "", false
		}
		out["max_early_data"] = o.EarlyData
		if o.DataHeader != "" {
			out["early_data_header_name"] = o.DataHeader
		}
	}
	if len(headers) != 0 {
		out["headers"] = headers
	}
	return out, host, true
}

func clashStreamGRPC(node *yaml.Node) (map[string]any, bool) {
	var o struct {
		ServiceName    string `yaml:"grpc-service-name"`
		UserAgent      string `yaml:"grpc-user-agent"`
		PingInterval   int64  `yaml:"ping-interval"`
		MaxConnections int    `yaml:"max-connections"`
		MinStreams     int    `yaml:"min-streams"`
		MaxStreams     int    `yaml:"max-streams"`
	}
	if !clashStreamKeys(node, "grpc-service-name", "grpc-user-agent", "ping-interval", "max-connections", "min-streams", "max-streams") ||
		(node.Kind != 0 && node.Decode(&o) != nil) || o.UserAgent != "" || o.PingInterval < 0 || o.PingInterval > math.MaxInt64/int64(time.Second) ||
		o.MaxConnections < 0 || o.MaxConnections > 1 || o.MinStreams != 0 || o.MaxStreams != 0 {
		return nil, false
	}
	if o.ServiceName == "" {
		o.ServiceName = "GunService" // Mihomo's default is not the engine's empty name.
	}
	path := o.ServiceName
	if !strings.HasPrefix(path, "/") {
		path = "/" + path + "/Tun"
	}
	if grpcname.RawPath(o.ServiceName) != path {
		return nil, false
	}
	out := map[string]any{"type": "grpc", "service_name": o.ServiceName}
	if o.PingInterval != 0 {
		out["idle_timeout"] = strconv.FormatInt(o.PingInterval, 10) + "s"
	}
	return out, true
}

func clashStreamHTTP(node *yaml.Node) (map[string]any, bool) {
	var o struct {
		Method  string
		Path    []string
		Headers map[string][]string
	}
	if !clashStreamKeys(node, "method", "path", "headers") || (node.Kind != 0 && node.Decode(&o) != nil) || len(o.Path) > 1 {
		return nil, false
	}
	if o.Method == "" {
		o.Method = http.MethodGet
	}
	if !httpguts.ValidHeaderFieldName(o.Method) {
		return nil, false
	}
	out := map[string]any{"type": "http", "method": o.Method}
	if len(o.Path) == 1 {
		out["path"] = (&url.URL{Path: o.Path[0]}).EscapedPath()
	}
	headers := make(map[string]string, len(o.Headers))
	for name, values := range o.Headers {
		if !httpguts.ValidHeaderFieldName(name) {
			return nil, false
		}
		name = http.CanonicalHeaderKey(name)
		if len(values) == 0 {
			continue
		}
		if name == "Host" {
			if out["host"] != nil || !clashStreamHosts(values) {
				return nil, false
			}
			out["host"] = values
			continue
		}
		// Mihomo chooses a random header value, not a comma-joined list.
		if _, exists := headers[name]; exists || len(values) != 1 || !httpguts.ValidHeaderFieldValue(values[0]) ||
			name == "Content-Length" || name == "Transfer-Encoding" {
			return nil, false
		}
		headers[name] = values[0]
	}
	if len(headers) != 0 {
		out["headers"] = headers
	}
	return out, true
}

func clashStreamH2(node *yaml.Node) (map[string]any, bool) {
	var o struct {
		Host []string
		Path string
	}
	if !clashStreamKeys(node, "host", "path") || (node.Kind != 0 && node.Decode(&o) != nil) || !clashStreamHosts(o.Host) {
		return nil, false
	}
	out := map[string]any{"type": "http"} // Both use PUT and www.example.com by default.
	if len(o.Host) != 0 {
		out["host"] = o.Host
	}
	if o.Path != "" {
		out["path"] = (&url.URL{Path: o.Path}).EscapedPath()
	}
	return out, true
}

func clashStreamHosts(hosts []string) bool {
	for _, host := range hosts {
		if host == "" || !httpguts.ValidHostHeader(host) {
			return false
		}
	}
	return true
}

func clashStreamEmpty(node *yaml.Node) bool {
	return node.Kind == 0 || node.Tag == "!!null" || node.Kind == yaml.MappingNode && len(node.Content) == 0
}

func clashStreamKeys(node *yaml.Node, fields ...string) bool {
	if node.Kind == 0 {
		return true
	}
	if node.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i < len(node.Content); i += 2 {
		key := node.Content[i]
		if key.Tag != "!!str" || !slices.Contains(fields, key.Value) {
			return false
		}
	}
	return true
}
