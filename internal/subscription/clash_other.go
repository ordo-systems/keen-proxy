package subscription

import (
	"encoding/base64"
	"math"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gofrs/uuid/v5"
	"golang.org/x/net/http/httpguts"
	"gopkg.in/yaml.v3"
)

// clashOtherOptions holds the shared TLS, transport, and rejection fields
// decoded once before protocol-specific conversion in clashConvertOther.
type clashOtherOptions struct {
	clashTLSFields    `yaml:",inline"`
	TLS               *bool
	UDP               *bool
	ClientFingerprint string               `yaml:"client-fingerprint"`
	Reality           map[string]yaml.Node `yaml:"reality-opts"`
	Smux              struct{ Enabled bool }
}

// clashConvertOther maps the non-stream Mihomo proxy schemas to the pinned
// engine's standalone outbounds. ShadowTLS is a wrapper in Mihomo, not a
// standalone proxy type, and Mihomo has no standalone Naive adapter.
func clashConvertOther(kind string, node *yaml.Node, out map[string]any) bool {
	var enableTLS, udpTransport bool
	switch kind {
	case "hysteria", "hysteria2", "tuic":
		enableTLS, udpTransport = true, true
	case "anytls":
		enableTLS = true
	case "socks5", "http":
	default:
		return false
	}
	var opts clashOtherOptions
	if node.Decode(&opts) != nil || opts.Smux.Enabled || len(opts.Reality) != 0 || opts.ServerName != "" ||
		kind != "anytls" && opts.ClientFingerprint != "" {
		return false
	}
	if opts.TLS != nil {
		if kind == "http" {
			enableTLS = *opts.TLS
		} else if *opts.TLS != enableTLS {
			return false // Required-TLS protocols cannot disable TLS; native SOCKS cannot negotiate it.
		}
	}
	// Capture the original server name before TUIC may replace out["server"] with its ip field.
	fallbackSNI := out["server"].(string)
	if udpTransport {
		// The upstream transport is UDP; the TCP dial options do not apply.
		delete(out, "tcp_fast_open")
		delete(out, "tcp_multi_path")
	}
	disableSNI, ok := opts.convert(kind, node, out)
	if !ok {
		return false
	}
	tls, ok := opts.clashTLSFields.outbound(enableTLS, fallbackSNI)
	if !ok {
		return false
	}
	if tls != nil {
		if disableSNI {
			if tls["ech"] != nil {
				return false
			}
			tls["disable_sni"] = true
			// Mihomo also disables standard certificate verification when clearing SNI.
			tls["insecure"] = true
		}
		fingerprint, ok := clashClientFingerprint(opts.ClientFingerprint)
		if !ok {
			return false
		}
		if fingerprint != "" {
			tls["utls"] = map[string]any{"enabled": true, "fingerprint": fingerprint}
		}
		out["tls"] = tls
	}
	return true
}

// convert applies protocol-specific constraints and delegates to the matching
// converter. It may update opts.ALPN for TUIC defaults and mutate out, so
// callers must capture fallbackSNI before calling it.
func (opts *clashOtherOptions) convert(kind string, node *yaml.Node, out map[string]any) (disableSNI, ok bool) {
	switch kind {
	case "hysteria":
		return false, clashHysteria(node, out) && (opts.ALPN == nil || len(opts.ALPN) != 0)
	case "hysteria2":
		return false, clashHysteria2(node, out)
	case "tuic":
		disableSNI, ok = clashTUIC(node, out)
		if opts.ALPN == nil {
			opts.ALPN = []string{"h3"}
		}
		return disableSNI, ok && len(opts.ALPN) != 0
	case "anytls":
		if opts.UDP != nil && !*opts.UDP || out["tcp_fast_open"] == true {
			return false, false
		}
		return false, clashAnyTLS(node, out)
	case "http":
		if len(opts.ALPN) != 0 || !clashStreamEmpty(&opts.ECHOpts) {
			return false, false
		}
		if opts.UDP != nil && *opts.UDP {
			return false, false
		}
		return false, clashSimpleProxy(kind, node, out)
	case "socks5":
		if !clashSimpleProxy(kind, node, out) {
			return false, false
		}
		if opts.UDP == nil || !*opts.UDP {
			out["network"] = "tcp"
		}
		return false, true
	default:
		return false, false
	}
}

const (
	clashBytesPerMbps = 125_000
	clashMaxSeconds   = math.MaxInt64 / uint64(time.Second)
)

var clashRateWithUnit = regexp.MustCompile(`^([0-9]+)\s*([KMGT]?)([Bb])ps$`)

// Mihomo treats bare numbers as Mbps and distinguishes bits from bytes in units.
func clashRateBPS(rate string) (uint64, bool) {
	if rate == "" {
		return 0, true
	}
	if n, err := strconv.ParseUint(rate, 10, 64); err == nil {
		if n > math.MaxInt64/clashBytesPerMbps {
			return 0, false
		}
		return n * clashBytesPerMbps, true
	}
	parts := clashRateWithUnit.FindStringSubmatch(rate)
	if parts == nil {
		return 0, false
	}
	n, err := strconv.ParseUint(parts[1], 10, 64)
	scale := [...]uint64{1, 1_000, 1_000_000, 1_000_000_000, 1_000_000_000_000}[strings.Index(" KMGT", parts[2])]
	if err != nil || n > math.MaxUint64/scale {
		return 0, false
	}
	n *= scale
	if parts[3] == "b" {
		n /= 8
	}
	return n, n <= math.MaxInt64
}

func clashHysteria(node *yaml.Node, out map[string]any) bool {
	var opts struct {
		Protocol     string
		ObfsProtocol string `yaml:"obfs-protocol"`
		Up           string
		Down         string
		UpSpeed      uint64 `yaml:"up-speed"`
		DownSpeed    uint64 `yaml:"down-speed"`
		Auth         string
		AuthString   string `yaml:"auth-str"`
		Obfs         string
		StreamWindow uint64 `yaml:"recv-window-conn"`
		ConnWindow   uint64 `yaml:"recv-window"`
		DisableMTU   bool   `yaml:"disable-mtu-discovery"`
		FastOpen     bool   `yaml:"fast-open"`
		Ports        string
		HopInterval  string `yaml:"hop-interval"`
	}
	if node.Decode(&opts) != nil || opts.FastOpen {
		return false
	}
	if opts.ObfsProtocol != "" {
		opts.Protocol = opts.ObfsProtocol
	}
	if opts.Protocol != "" && opts.Protocol != "udp" {
		return false
	}
	for _, direction := range [...]struct {
		key, value string
		override   uint64
	}{{"up", opts.Up, opts.UpSpeed}, {"down", opts.Down, opts.DownSpeed}} {
		bps, ok := clashRateBPS(direction.value)
		if !ok || bps == 0 || direction.override > math.MaxInt32/clashBytesPerMbps {
			return false
		}
		if direction.override != 0 {
			bps = direction.override * clashBytesPerMbps
		}
		if bps < 16_384 { // The native Hysteria client rejects lower rates.
			return false
		}
		out[direction.key] = strconv.FormatUint(bps, 10) + " Bps"
	}
	if opts.Auth != "" {
		if _, err := base64.StdEncoding.DecodeString(opts.Auth); err != nil {
			return false
		}
		out["auth"] = opts.Auth // Mihomo prefers base64 auth; the engine prefers auth_str.
	} else if opts.AuthString != "" {
		out["auth_str"] = opts.AuthString
	}
	if opts.Obfs != "" {
		out["obfs"] = opts.Obfs
	}
	// The engine's legacy recv_window_conn targets the connection window; its
	// recv_window targets the stream window. Mihomo's targets are reversed.
	if opts.StreamWindow != 0 {
		out["recv_window"] = opts.StreamWindow
	}
	if opts.ConnWindow != 0 {
		out["recv_window_conn"] = opts.ConnWindow
	}
	if opts.DisableMTU {
		out["disable_mtu_discovery"] = true
	}
	return clashHysteriaHops("hysteria", opts.Ports, opts.HopInterval, out)
}

func clashHysteria2(node *yaml.Node, out map[string]any) bool {
	var opts struct {
		Password     string
		Up           string
		Down         string
		Obfs         string
		ObfsPassword string `yaml:"obfs-password"`
		PacketMin    int    `yaml:"obfs-min-packet-size"`
		PacketMax    int    `yaml:"obfs-max-packet-size"`
		Ports        string
		HopInterval  string                `yaml:"hop-interval"`
		BBRProfile   string                `yaml:"bbr-profile"`
		CWND         int                   `yaml:"cwnd"`
		UDPMTU       int                   `yaml:"udp-mtu"`
		Handshake    int                   `yaml:"handshake-timeout"`
		InitStream   uint64                `yaml:"initial-stream-receive-window"`
		MaxStream    uint64                `yaml:"max-stream-receive-window"`
		InitConn     uint64                `yaml:"initial-connection-receive-window"`
		MaxConn      uint64                `yaml:"max-connection-receive-window"`
		Realm        struct{ Enable bool } `yaml:"realm-opts"`
	}
	if node.Decode(&opts) != nil || opts.Realm.Enable || opts.CWND != 0 || opts.UDPMTU != 0 || opts.Handshake != 0 ||
		opts.InitStream != 0 || opts.MaxStream != 0 || opts.InitConn != 0 || opts.MaxConn != 0 {
		return false
	}
	out["password"] = opts.Password
	for _, rate := range [...]struct{ key, value string }{{"up_mbps", opts.Up}, {"down_mbps", opts.Down}} {
		bps, ok := clashRateBPS(rate.value)
		// The engine accepts only whole Mbps and multiplies them as an int,
		// including on 32-bit routers.
		if !ok || bps%clashBytesPerMbps != 0 || bps > math.MaxInt32 {
			return false
		}
		if bps != 0 {
			out[rate.key] = int(bps / clashBytesPerMbps)
		}
	}
	switch opts.BBRProfile {
	case "":
	case "standard", "conservative", "aggressive":
		out["bbr_profile"] = opts.BBRProfile
	default:
		return false
	}
	switch opts.Obfs {
	case "", "salamander":
		if opts.PacketMin != 0 || opts.PacketMax != 0 || (opts.Obfs != "") != (opts.ObfsPassword != "") {
			return false
		}
		if opts.Obfs != "" {
			out["obfs"] = map[string]any{"type": opts.Obfs, "password": opts.ObfsPassword}
		}
	case "gecko":
		if opts.PacketMin == 0 {
			opts.PacketMin = 512
		}
		if opts.PacketMax == 0 {
			opts.PacketMax = 1200
		}
		if opts.ObfsPassword == "" || opts.PacketMin < 1 || opts.PacketMax > 2048 || opts.PacketMin > opts.PacketMax {
			return false
		}
		out["obfs"] = map[string]any{
			"type": "gecko", "password": opts.ObfsPassword, "min_packet_size": opts.PacketMin, "max_packet_size": opts.PacketMax,
		}
	default:
		return false
	}
	return clashHysteriaHops("hysteria2", opts.Ports, opts.HopInterval, out)
}

func clashUintRange(value string, bits int) (uint64, uint64, bool) {
	first, last, hasRange := strings.Cut(value, "-")
	lo, err := strconv.ParseUint(first, 10, bits)
	if err != nil {
		return 0, 0, false
	}
	if !hasRange {
		return lo, lo, true
	}
	hi, err := strconv.ParseUint(last, 10, bits)
	return min(lo, hi), max(lo, hi), err == nil
}

// Translate a finite port list without expanding any range from a feed.
func clashHysteriaHops(kind, ports, interval string, out map[string]any) bool {
	if ports == "" {
		return true
	}
	v2 := kind == "hysteria2"
	if v2 {
		ports = strings.ReplaceAll(strings.TrimSpace(ports), "/", ",")
		if ports == "*" {
			return true
		}
		if strings.Count(ports, ",") >= 28 {
			return false
		}
	}
	var ranges []string
	var firstPort int
	for value := range strings.SplitSeq(ports, ",") {
		if v2 {
			value = strings.TrimSpace(value)
			if value == "" {
				continue
			}
		}
		lo, hi, ok := clashUintRange(value, 16)
		if !ok || lo == 0 || len(ranges) == 256 {
			return false
		}
		if firstPort == 0 {
			firstPort = int(lo)
		}
		ranges = append(ranges, strconv.FormatUint(lo, 10)+":"+strconv.FormatUint(hi, 10))
	}
	if len(ranges) == 0 {
		return v2 // An empty Mihomo v2 list falls back to the single port.
	}
	if !v2 && strings.Contains(interval, "-") {
		return false // Hysteria v1 takes a fixed interval, not a range.
	}
	lo, hi := uint64(0), uint64(0)
	if interval != "" {
		var ok bool
		lo, hi, ok = clashUintRange(interval, 64)
		if !ok || hi > clashMaxSeconds {
			return false
		}
	}
	if v2 {
		if lo == 0 {
			lo = 30
		}
		lo = max(lo, 5)
		if port, present := out["server_port"]; present {
			if _, valid := portNumber(port); !valid {
				return false
			}
			delete(out, "server_port") // Mihomo ignores it when hopping is configured.
		}
	} else {
		if lo == 0 {
			lo = 10
		}
		if lo < 5 {
			return false
		}
		if _, present := out["server_port"]; !present {
			// The engine uses server_ports instead, but the app requires a base
			// port on Hysteria v1. Use a port from the configured range.
			out["server_port"] = firstPort
		}
	}
	out["server_ports"] = ranges
	out["hop_interval"] = (time.Duration(lo) * time.Second).String()
	if hi > lo {
		out["hop_interval_max"] = (time.Duration(hi) * time.Second).String()
	}
	return true
}

func clashTUIC(node *yaml.Node, out map[string]any) (disableSNI, ok bool) {
	var opts struct {
		Token         string
		UUID          string
		Password      string
		IP            string `yaml:"ip"`
		UDPRelay      string `yaml:"udp-relay-mode"`
		Congestion    string `yaml:"congestion-controller"`
		ReduceRTT     bool   `yaml:"reduce-rtt"`
		DisableSNI    bool   `yaml:"disable-sni"`
		UDPOverStream bool   `yaml:"udp-over-stream"`
		StreamVersion int    `yaml:"udp-over-stream-version"`
		Heartbeat     int    `yaml:"heartbeat-interval"`
		Request       int    `yaml:"request-timeout"`
		FastOpen      bool   `yaml:"fast-open"`
		MaxPacket     int    `yaml:"max-udp-relay-packet-size"`
		MaxDatagram   int    `yaml:"max-datagram-frame-size"`
		MaxStreams    int    `yaml:"max-open-streams"`
		CWND          int    `yaml:"cwnd"`
		BBRProfile    string `yaml:"bbr-profile"`
		StreamWindow  uint64 `yaml:"recv-window-conn"`
		ConnWindow    uint64 `yaml:"recv-window"`
		DisableMTU    bool   `yaml:"disable-mtu-discovery"`
	}
	if node.Decode(&opts) != nil || opts.Token != "" || opts.FastOpen ||
		(opts.Heartbeat != 0 && opts.Heartbeat != 10000) || (opts.Request != 0 && opts.Request != 8000) ||
		opts.MaxPacket != 0 || opts.MaxDatagram != 0 || opts.MaxStreams != 0 || opts.CWND != 0 ||
		(opts.BBRProfile != "" && opts.BBRProfile != "standard") || opts.StreamWindow != 0 || opts.ConnWindow != 0 || opts.DisableMTU {
		return false, false
	}
	id, err := uuid.FromString(opts.UUID)
	if err != nil {
		return false, false
	}
	out["uuid"], out["password"] = id.String(), opts.Password
	if opts.IP != "" {
		ip, err := netip.ParseAddr(opts.IP)
		if err != nil || ip.Zone() != "" {
			return false, false
		}
		out["server"] = ip.String() // Keep the original domain as the TLS name.
	}
	switch opts.Congestion {
	case "":
	case "cubic", "new_reno", "bbr":
		out["congestion_control"] = opts.Congestion
	default:
		return false, false
	}
	if opts.UDPRelay != "" && opts.UDPRelay != "native" && opts.UDPRelay != "quic" {
		return false, false
	}
	if opts.StreamVersion < 0 || opts.StreamVersion > 2 || opts.UDPOverStream && opts.StreamVersion != 2 {
		return false, false // Mihomo defaults to version 1; the engine implements version 2 only.
	}
	if opts.UDPOverStream {
		out["udp_over_stream"] = true
	} else if opts.UDPRelay != "" {
		out["udp_relay_mode"] = opts.UDPRelay
	}
	if opts.ReduceRTT {
		out["zero_rtt_handshake"] = true
	}
	return opts.DisableSNI, true
}

func clashAnyTLS(node *yaml.Node, out map[string]any) bool {
	var opts struct {
		Password     string
		IdleCheck    uint64 `yaml:"idle-session-check-interval"`
		IdleTimeout  uint64 `yaml:"idle-session-timeout"`
		MinIdle      uint64 `yaml:"min-idle-session"`
		Metadata     string `yaml:"client-metadata"`
		DisableReuse bool   `yaml:"disable-reuse"`
	}
	if node.Decode(&opts) != nil || opts.Metadata != "" || opts.DisableReuse ||
		opts.IdleCheck > clashMaxSeconds || opts.IdleTimeout > clashMaxSeconds || opts.MinIdle > math.MaxInt32 {
		return false
	}
	out["password"] = opts.Password
	if opts.IdleCheck != 0 {
		out["idle_session_check_interval"] = (time.Duration(opts.IdleCheck) * time.Second).String()
	}
	if opts.IdleTimeout != 0 {
		out["idle_session_timeout"] = (time.Duration(opts.IdleTimeout) * time.Second).String()
	}
	if opts.MinIdle != 0 {
		out["min_idle_session"] = int(opts.MinIdle)
	}
	return true
}

func clashSimpleProxy(kind string, node *yaml.Node, out map[string]any) bool {
	var opts struct {
		Username string
		Password string
		Headers  map[string]string
	}
	if node.Decode(&opts) != nil || opts.Username == "" && opts.Password != "" {
		return false
	}
	if kind == "socks5" {
		if len(opts.Username) > 255 || len(opts.Password) > 255 || len(opts.Headers) != 0 {
			return false
		}
		out["type"], out["version"] = "socks", "5"
	} else if (opts.Username == "") != (opts.Password == "") {
		// Mihomo sends HTTP Basic credentials only if both are nonempty.
		return false
	}
	if opts.Username != "" {
		out["username"], out["password"] = opts.Username, opts.Password
	}
	if len(opts.Headers) != 0 {
		headers := make(map[string]string, len(opts.Headers))
		for key, value := range opts.Headers {
			if !httpguts.ValidHeaderFieldName(key) || !httpguts.ValidHeaderFieldValue(value) {
				return false
			}
			key = http.CanonicalHeaderKey(key)
			if _, exists := headers[key]; exists {
				return false
			}
			switch key {
			case "Host":
				if value == "" || !httpguts.ValidHostHeader(value) {
					return false
				}
			case "Content-Length", "Trailer", "Transfer-Encoding":
				return false // net/http manages these separately from custom headers.
			case "Proxy-Authorization":
				if opts.Username != "" {
					return false // The two clients apply different precedence to Basic credentials.
				}
			}
			headers[key] = value
		}
		out["headers"] = headers
	}
	return true
}
