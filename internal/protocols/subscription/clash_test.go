package subscription

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
			require.NoError(t, err)
			require.Len(t, servers, 1)
			s := servers[0]
			out, err := s.ParseOutbound()
			require.NoError(t, err)
			assert.Equal(t, "\U0001F1E9\U0001F1EA Berlin", s.Name)
			assert.Equal(t, "vless", out["type"])
			assert.Equal(t, "one.example", out["server"])
			assert.Equal(t, 443, out["server_port"])
			tls, ok := out["tls"].(map[string]any)
			require.True(t, ok, "wrong TLS options: %v", out["tls"])
			assert.Equal(t, true, tls["enabled"])
			assert.Equal(t, "one.example", tls["server_name"])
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
	require.NoError(t, err)
	require.Len(t, servers, 2)
	assert.Equal(t, "\U0001F1E9\U0001F1EA Berlin", servers[0].Name)
	assert.Equal(t, "\U0001F1E9\U0001F1EA Second", servers[1].Name)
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
			require.Empty(t, servers)
			require.ErrorContains(t, err, "Clash YAML")
			assert.NotContains(t, err.Error(), secret)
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
	require.NoError(t, err)
	require.Len(t, servers, MaxServers)
	assert.Equal(t, fmt.Sprintf("Node %d", MaxServers-1), servers[MaxServers-1].Name)
	body := "proxies:\n" + clashVLESSFixture + "#" + strings.Repeat("x", maxClashBytes)
	servers, err = Parse([]byte(body))
	assert.Empty(t, servers, "oversized feed")
	require.ErrorContains(t, err, "exceeds", "oversized feed")
	body = "proxies:\n" + strings.Repeat("  - {type: direct}\n", maxClashEntries) + clashVLESSFixture
	servers, err = Parse([]byte(body))
	assert.Empty(t, servers, "processed entries past the scan cap")
	require.ErrorContains(t, err, "no supported proxy profiles", "processed entries past the scan cap")
	body = "proxies:\n" + clashVLESSFixture + "rules: [" + strings.Repeat("DIRECT,", maxClashMarkers) + "DIRECT]\n"
	servers, err = Parse([]byte(body))
	assert.Empty(t, servers, "dense ignored rule list below the byte cap")
	require.ErrorContains(t, err, "too complex", "dense ignored rule list below the byte cap")
}

func TestParseLinkFragmentDoesNotBecomeClashFeed(t *testing.T) {
	link := strings.Replace(vlessLink, "Server%20One", "proxies: Europe", 1)
	servers, err := Parse([]byte(link))
	require.NoError(t, err)
	require.Len(t, servers, 1)
	assert.Equal(t, link, servers[0].Link)
}

func TestParseClashSMUX(t *testing.T) {
	const base = "proxies:\n  - {name: Relay, type: ss, server: one.example, port: 443, cipher: aes-128-gcm, password: fixture, smux: %s}\n"
	servers, err := Parse([]byte(fmt.Sprintf(base, `{enabled: true, protocol: yamux, max-streams: 4, padding: true}`)))
	require.NoError(t, err)
	require.Len(t, servers, 1)
	mux, ok := servers[0].Outbound["multiplex"].(map[string]any)
	require.True(t, ok, "wrong multiplex options: %v", servers[0].Outbound["multiplex"])
	assert.Equal(t, true, mux["enabled"])
	assert.Equal(t, "yamux", mux["protocol"])
	assert.Equal(t, 4, mux["max_streams"])
	assert.Equal(t, true, mux["padding"])
	for _, flags := range []string{
		`{enabled: true, protocol: other}`,
		`{enabled: true, max-connections: 2, max-streams: 4}`,
		`{enabled: true, brutal-opts: {enabled: true}}`,
	} {
		servers, err := Parse([]byte(fmt.Sprintf(base, flags)))
		assert.Empty(t, servers, "accepted unrepresentable multiplex profile %s", flags)
		assert.Error(t, err, "accepted unrepresentable multiplex profile %s", flags)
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
		require.NoError(t, err, "network %s removed an otherwise usable server", tc.value)
		require.Len(t, servers, 1, "network %s removed an otherwise usable server", tc.value)
		if tc.valid {
			assert.Contains(t, servers[0].Outbound, "network", "network %s presence", tc.value)
		} else {
			assert.NotContains(t, servers[0].Outbound, "network", "network %s presence", tc.value)
		}
	}
}
