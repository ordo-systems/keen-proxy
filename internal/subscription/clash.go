package subscription

import (
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// yaml.v3 materializes a document tree before decoding individual profiles.
// Bound that tree separately from the fetched body and retained server list.
const maxClashBytes = 1 << 20
const maxClashMarkers = 24 << 10
const maxClashEntries = 4096

var clashBlockKey = regexp.MustCompile(`(?m)^[ \t]*(?:proxies|"proxies"|'proxies')[ \t]*:`)
var clashFlowKey = regexp.MustCompile(`[,{][ \t\r\n]*(?:proxies|"proxies"|'proxies')[ \t]*:`)

func looksLikeClash(text string) bool {
	if !strings.Contains(text, "proxies") {
		return false
	}
	if clashBlockKey.MatchString(text) {
		return true
	}
	for text != "" {
		line, rest, _ := strings.Cut(text, "\n")
		line = strings.TrimSpace(line)
		switch {
		case line == "", line == "---", strings.HasPrefix(line, "#"), strings.HasPrefix(line, "%"):
			text = rest
		case strings.HasPrefix(line, "--- "):
			text = strings.TrimSpace(text[len("--- "):])
		default:
			return strings.HasPrefix(line, "{") && clashFlowKey.MatchString(text)
		}
	}
	return false
}

// Bound tree growth before yaml.v3 allocates nodes. Count potential YAML
// delimiters, including Unicode line breaks, even inside comments and scalars:
// this deliberately overcounts rather than maintaining a second YAML lexer.
func boundedClashDocument(text string) bool {
	markers := 0
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '\n', '\r', '\x85', '\xa8', '\xa9', ':', ',', '-', '?', '[', ']', '{', '}':
			markers++
			if markers > maxClashMarkers {
				return false
			}
		}
	}
	return true
}

var errClashYAML = errors.New("invalid Clash YAML subscription")

// parseClash imports only standalone proxy profiles. Other top-level
// configuration stays in the source document and never reaches the engine.
func parseClash(text string) ([]Server, error) {
	if len(text) > maxClashBytes {
		return nil, errors.New("Clash YAML subscription exceeds 1 MiB")
	}
	if !boundedClashDocument(text) {
		return nil, errors.New("Clash YAML subscription is too complex")
	}
	dec := yaml.NewDecoder(strings.NewReader(text))
	var doc, extra yaml.Node
	// Do not return YAML diagnostics: they may quote a provider credential.
	if err := dec.Decode(&doc); err != nil || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, errClashYAML
	}
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errClashYAML
	}
	root := doc.Content[0]
	var proxies *yaml.Node
	for i := 0; i < len(root.Content); i += 2 {
		key, value := root.Content[i], root.Content[i+1]
		if key.Kind != yaml.ScalarNode || key.Value != "proxies" {
			continue
		}
		if proxies != nil || value.Kind != yaml.SequenceNode {
			return nil, errClashYAML
		}
		proxies = value
	}
	if proxies == nil {
		return nil, errClashYAML
	}

	var servers []Server
	seen := map[[32]byte]bool{}
	for _, node := range proxies.Content[:min(len(proxies.Content), maxClashEntries)] {
		server, ok := clashServer(node)
		if !ok {
			continue
		}
		key := server.ProfileKey()
		if seen[key] {
			continue
		}
		seen[key] = true
		servers = append(servers, server)
		if len(servers) == MaxServers {
			break
		}
	}
	if len(servers) == 0 {
		return nil, errors.New("Clash YAML subscription contains no supported proxy profiles")
	}
	return servers, nil
}

// clashServer validates common endpoint fields, then converts one of the known
// Clash schemas. The normal subscription allowlist is the last boundary.
func clashServer(node *yaml.Node) (Server, bool) {
	remaining := 512
	if node.Kind != yaml.MappingNode || !boundedClashNode(node, 0, &remaining) {
		return Server{}, false
	}
	normalizeClashKeys(node)
	var opts struct {
		Name          string
		Type          string
		Server        string
		Port          *string
		DialerProxy   string `yaml:"dialer-proxy"`
		InterfaceName string `yaml:"interface-name"`
		RoutingMark   int    `yaml:"routing-mark"`
		IPVersion     string `yaml:"ip-version"`
		TFO           bool   `yaml:"tfo"`
		MPTCP         bool
		SMUX          struct {
			Enabled        bool
			Protocol       string
			MaxConnections int `yaml:"max-connections"`
			MinStreams     int `yaml:"min-streams"`
			MaxStreams     int `yaml:"max-streams"`
			Padding        bool
			OnlyTCP        bool                   `yaml:"only-tcp"`
			Brutal         struct{ Enabled bool } `yaml:"brutal-opts"`
		}
	}
	if node.Decode(&opts) != nil || strings.TrimSpace(opts.Name) == "" || opts.Server == "" || strings.ContainsAny(opts.Server, " \t\r\n\x00") ||
		opts.DialerProxy != "" || opts.InterfaceName != "" || opts.RoutingMark != 0 || (opts.IPVersion != "" && opts.IPVersion != "dual") {
		return Server{}, false
	}
	out := map[string]any{"type": opts.Type, "server": opts.Server}
	if opts.Port != nil {
		port, err := strconv.Atoi(*opts.Port)
		if err != nil || port < 1 || port > 65535 {
			return Server{}, false
		}
		out["server_port"] = port
	}
	if opts.TFO {
		out["tcp_fast_open"] = true
	}
	if opts.MPTCP {
		out["tcp_multi_path"] = true
	}
	if !clashConvertStream(opts.Type, node, out) && !clashConvertOther(opts.Type, node, out) && !clashConvertTrustTunnel(opts.Type, node, out) {
		return Server{}, false
	}
	if m := opts.SMUX; m.Enabled {
		switch out["type"] {
		case "vless", "vmess", "trojan", "shadowsocks":
		default:
			return Server{}, false
		}
		if m.Brutal.Enabled || m.OnlyTCP && out["network"] != "tcp" ||
			out["udp_over_tcp"] != nil || out["flow"] == "xtls-rprx-vision" ||
			m.MaxConnections < 0 || m.MinStreams < 0 || m.MaxStreams < 0 ||
			m.MaxStreams != 0 && (m.MaxConnections != 0 || m.MinStreams != 0) {
			return Server{}, false
		}
		switch m.Protocol {
		case "":
			m.Protocol = "h2mux"
		case "h2mux", "smux", "yamux":
		default:
			return Server{}, false
		}
		out["multiplex"] = map[string]any{
			"enabled": true, "protocol": m.Protocol, "padding": m.Padding,
			"max_connections": m.MaxConnections, "min_streams": m.MinStreams, "max_streams": m.MaxStreams,
		}
	}
	clean, ok := SanitizeOutbound(out)
	return Server{Name: opts.Name, Outbound: clean}, ok
}

// Disallow aliases and merges before Node.Decode. Bound width and recursion so
// field lookup and duplicate checking cannot do unbounded work on one profile.
func boundedClashNode(node *yaml.Node, depth int, remaining *int) bool {
	if depth > 16 || *remaining == 0 || node.Kind == yaml.AliasNode || node.Tag == "!!merge" || len(node.Content) > 256 {
		return false
	}
	*remaining = *remaining - 1
	for _, child := range node.Content {
		if !boundedClashNode(child, depth+1, remaining) {
			return false
		}
	}
	return true
}

// Normalize Mihomo option names, but never names in data maps such as headers.
func normalizeClashKeys(node *yaml.Node) {
	if node.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i < len(node.Content); i += 2 {
		key := node.Content[i]
		if key.Kind != yaml.ScalarNode || key.Tag != "!!str" {
			continue
		}
		key.Value = strings.ToLower(strings.ReplaceAll(key.Value, "_", "-"))
		switch key.Value {
		case "smux", "brutal-opts", "realm-opts", "ech-opts", "reality-opts", "ss-opts",
			"ws-opts", "grpc-opts", "http-opts", "h2-opts", "http-upgrade-opts", "xhttp-opts":
			normalizeClashKeys(node.Content[i+1])
		}
	}
}
