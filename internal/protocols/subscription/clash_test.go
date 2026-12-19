package subscription

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
)

const clashVLESSFixture = `  - name: "\U0001F1E9\U0001F1EA Berlin"
    type: vless
    server: one.example
    port: 443
    uuid: 11111111-2222-4333-8444-555555555555
    tls: true
    servername: one.example
`

func TestParseClashFeedFormats(t *testing.T) {
	plain := "# sample config\nproxies:\n" + clashVLESSFixture + `proxy-groups:
  - {name: Auto, type: select, proxies: [unused]}
rules:
  - MATCH,Auto
`
	compact := `{proxies: [{name: "\U0001F1E9\U0001F1EA Berlin", type: vless, server: one.example, port: 443, uuid: "11111111-2222-4333-8444-555555555555", tls: true, servername: one.example}]}`
	plainWithURL := plain + "health-check:\n  url: https://example.com/health\n"
	feeds := map[string]string{"plain": plain, "plain with URL": plainWithURL, "BOM": "\ufeff" + plain, "flow": compact,
		"flow after comments": "# example\n---\n" + compact, "flow after marker": "--- " + compact,
		"quoted port": strings.Replace(plain, "port: 443", `port: "443"`, 1),
		"quoted key":  strings.Replace(plain, "proxies:", "'proxies':", 1)}
	for name, enc := range map[string]*base64.Encoding{
		"base64": base64.StdEncoding, "base64 raw": base64.RawStdEncoding,
		"base64 URL": base64.URLEncoding, "base64 raw URL": base64.RawURLEncoding,
	} {
		body := enc.EncodeToString([]byte("\ufeff" + plain))
		feeds[name] = body[:50] + "\r\n" + body[50:]
	}
	feeds["base64 with URL"] = base64.StdEncoding.EncodeToString([]byte("\ufeff" + plainWithURL))
	for name, body := range feeds {
		t.Run(name, func(t *testing.T) {
			servers, err := Parse([]byte(body))
			if err != nil || len(servers) != 1 {
				t.Fatalf("got %d servers, err=%v", len(servers), err)
			}
			s := servers[0]
			out, err := s.ParseOutbound()
			if err != nil || s.Name != "\U0001F1E9\U0001F1EA Berlin" || out["type"] != "vless" || out["server"] != "one.example" || out["server_port"] != 443 {
				t.Fatalf("wrong profile: %v, %v", s, err)
			}
			if tls, ok := out["tls"].(map[string]any); !ok || tls["enabled"] != true || tls["server_name"] != "one.example" {
				t.Fatalf("wrong TLS options: %v", out["tls"])
			}
		})
	}
}

func TestParseClashSkipsUnusableProfilesAndDeduplicates(t *testing.T) {
	body := "proxies:\n" + `  - {name: not standalone, type: direct, server: one.example, port: 80}
  - {name: bad endpoint, type: trojan, server: bad.example, port: 65536, password: fixture}
  - {name: chained, type: trojan, server: relay.example, port: 443, password: fixture, dialer-proxy: relay}
  - {name: fractional port, type: trojan, server: bad.example, port: 443.9, password: fixture}
  - {name: ambiguous, type: trojan, server: one.example, server: two.example, port: 443, password: fixture}
` + clashVLESSFixture + strings.Replace(clashVLESSFixture, "Berlin", "Renamed", 1) +
		strings.ReplaceAll(strings.Replace(clashVLESSFixture, "Berlin", "Second", 1), "one.example", "two.example")
	servers, err := Parse([]byte(body))
	if err != nil || len(servers) != 2 || servers[0].Name != "\U0001F1E9\U0001F1EA Berlin" || servers[1].Name != "\U0001F1E9\U0001F1EA Second" {
		t.Fatalf("unexpected profiles: %v, %v", servers, err)
	}
}

func TestParseClashRejectsInvalidDocumentWithoutProfileDetails(t *testing.T) {
	const secret = "synthetic-password-sentinel"
	valid := "proxies:\n" + clashVLESSFixture
	for name, body := range map[string]string{
		"empty list":                  "proxies: []",
		"truncated after valid entry": valid + "  - {name: bad, password: " + secret + ", server: [",
		"extra document":              valid + "---\nproxies: []\n",
		"duplicate list":              valid + "proxies: []\n",
		"wrong shape":                 "proxies: {name: invalid}",
		"only unrelated nested list":  "config:\n  proxies: []\n",
		"profile uses YAML reference": "defaults: &host one.example\nproxies:\n" + strings.Replace(clashVLESSFixture, "server: one.example", "server: *host", 1),
	} {
		t.Run(name, func(t *testing.T) {
			servers, err := Parse([]byte(body))
			if len(servers) != 0 || err == nil || !strings.Contains(err.Error(), "Clash YAML") || strings.Contains(err.Error(), secret) {
				t.Fatalf("expected a safe Clash format error, got %d servers, err=%v", len(servers), err)
			}
		})
	}
}

func TestParseClashBounds(t *testing.T) {
	var input strings.Builder
	input.WriteString("proxies:\n")
	for i := 0; i < MaxServers+1; i++ {
		fmt.Fprintf(&input, "  - {name: Node %d, type: trojan, server: node%d.example, port: 443, password: fixture}\n", i, i)
	}
	servers, err := Parse([]byte(input.String()))
	if err != nil || len(servers) != MaxServers || servers[MaxServers-1].Name != fmt.Sprintf("Node %d", MaxServers-1) {
		t.Fatalf("expected the first %d servers, got %d, err=%v", MaxServers, len(servers), err)
	}
	body := "proxies:\n" + clashVLESSFixture + "#" + strings.Repeat("x", maxClashBytes)
	if servers, err := Parse([]byte(body)); len(servers) != 0 || err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized feed: %d servers, err=%v", len(servers), err)
	}
	body = "proxies:\n" + strings.Repeat("  - {type: direct}\n", maxClashEntries) + clashVLESSFixture
	if servers, err := Parse([]byte(body)); len(servers) != 0 || err == nil || !strings.Contains(err.Error(), "no supported proxy profiles") {
		t.Fatalf("processed entries past the scan cap: %d servers, err=%v", len(servers), err)
	}
	body = "proxies:\n" + clashVLESSFixture + "rules: [" + strings.Repeat("DIRECT,", maxClashMarkers) + "DIRECT]\n"
	if servers, err := Parse([]byte(body)); len(servers) != 0 || err == nil || !strings.Contains(err.Error(), "too complex") {
		t.Fatalf("dense ignored rule list below the byte cap: %d servers, err=%v", len(servers), err)
	}
}

func TestParseLinkFragmentDoesNotBecomeClashFeed(t *testing.T) {
	link := strings.Replace(vlessLink, "Server%20One", "proxies: Europe", 1)
	servers, err := Parse([]byte(link))
	if err != nil || len(servers) != 1 || servers[0].Link != link {
		t.Fatalf("expected original link, got %v, %v", servers, err)
	}
}

func TestParseClashSMUX(t *testing.T) {
	const base = "proxies:\n  - {name: Relay, type: ss, server: one.example, port: 443, cipher: aes-128-gcm, password: fixture, smux: %s}\n"
	servers, err := Parse([]byte(fmt.Sprintf(base, `{enabled: true, protocol: yamux, max-streams: 4, padding: true}`)))
	if err != nil || len(servers) != 1 {
		t.Fatalf("got %d servers, err=%v", len(servers), err)
	}
	mux, _ := servers[0].Outbound["multiplex"].(map[string]any)
	if mux["enabled"] != true || mux["protocol"] != "yamux" || mux["max_streams"] != 4 || mux["padding"] != true {
		t.Fatalf("wrong multiplex options: %v", mux)
	}
	for _, flags := range []string{
		`{enabled: true, protocol: other}`,
		`{enabled: true, max-connections: 2, max-streams: 4}`,
		`{enabled: true, brutal-opts: {enabled: true}}`,
	} {
		if servers, err := Parse([]byte(fmt.Sprintf(base, flags))); len(servers) != 0 || err == nil {
			t.Fatalf("accepted unrepresentable multiplex profile %s", flags)
		}
	}
}

func TestParseSingBoxJSONNetworkListKeepsServer(t *testing.T) {
	const profile = `{"type":"socks","tag":"node","server":"one.example","server_port":1080,"network":%s}`
	for _, tc := range []struct {
		value string
		valid bool
	}{
		{`"tcp"`, true},
		{`["udp"]`, true},
		{`["tcp","udp"]`, true},
		{`[]`, true},
		{`["http"]`, false},
		{`false`, false},
	} {
		servers, err := Parse([]byte("[" + fmt.Sprintf(profile, tc.value) + "]"))
		if err != nil || len(servers) != 1 {
			t.Fatalf("network %s removed an otherwise usable server: %v, %v", tc.value, servers, err)
		}
		if _, ok := servers[0].Outbound["network"]; ok != tc.valid {
			t.Fatalf("network %s presence = %t, want %t", tc.value, ok, tc.valid)
		}
	}
}
