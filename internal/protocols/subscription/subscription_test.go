package subscription

import (
	"context"
	"encoding/base64"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const vlessLink = "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&sni=example.com&type=tcp#Server%20One"
const trojanLink = "trojan://password@example.net:443?security=tls#Server%20Two"

func TestParsePlainLinks(t *testing.T) {
	body := "# provider banner\n" + vlessLink + "\n\n" + trojanLink + "\n// comment\nnot a link\n"
	servers, err := Parse([]byte(body))
	require.NoError(t, err)
	require.Len(t, servers, 2)
	assert.Equal(t, "Server One", servers[0].Name)
	assert.Equal(t, vlessLink, servers[0].Link)
	assert.Equal(t, "Server Two", servers[1].Name)
}

func TestParseSkipsTUICSecurityNone(t *testing.T) {
	body := strings.Join([]string{
		"tuic://11111111-2222-3333-4444-555555555555:pw@tu.example:443?security=none#Broken",
		"hysteria2://pw@hy.example:443?security=none#BrokenHy2",
		"anytls://pw@any.example:443?security=none#BrokenAnyTLS",
		vlessLink,
	}, "\n")
	servers, err := Parse([]byte(body))
	require.NoError(t, err)
	require.Len(t, servers, 1)
	assert.Equal(t, vlessLink, servers[0].Link)
}

func TestParseLinksIgnoresSpiderX(t *testing.T) {
	const vless = "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=reality&pbk=PUBKEY&sid=ab&sni=v.example&fp=chrome&spx=%2F#VLESS"
	const trojan = "trojan://pw@example.com:443?security=reality&pbk=PUBKEY&sid=cd&sni=t.example&fp=chrome&spx=%2Fcrawl%2Fpath#Trojan"
	bad := strings.Join([]string{
		"vless://11111111-2222-3333-4444-555555555555@example.com:443?security=reality&pbk=PUBKEY&fm=1-3&spx=%2Fcrawl#BadFm",
		"trojan://pw@example.com:443?security=reality&pbk=PUBKEY&pqv=abc&spx=%2Fcrawl#BadPqv",
		"trojan://pw@example.com:443?security=tls&spx=%2Fcrawl#BadTrojanTLS",
	}, "\n")
	servers, err := Parse([]byte(bad + "\n" + vless + "\n" + trojan))
	require.NoError(t, err)
	require.Len(t, servers, 2)
	assert.Equal(t, vless, servers[0].Link)
	assert.Equal(t, trojan, servers[1].Link)
	for i, want := range []struct{ name, sni, sid string }{
		{"VLESS", "v.example", "ab"},
		{"Trojan", "t.example", "cd"},
	} {
		assert.Equal(t, want.name, servers[i].Name, "server %d name", i)
		o, err := servers[i].ParseOutbound()
		require.NoError(t, err, "%s: ParseOutbound", want.name)
		tls, ok := o["tls"].(map[string]any)
		if !assert.True(t, ok, "%s outbound missing tls", want.name) {
			continue
		}
		reality, ok := tls["reality"].(map[string]any)
		if !assert.True(t, ok, "%s outbound missing reality", want.name) {
			continue
		}
		assert.Equal(t, want.sni, tls["server_name"], "%s outbound changed server_name", want.name)
		assert.Equal(t, "PUBKEY", reality["public_key"], "%s outbound changed public_key", want.name)
		assert.Equal(t, want.sid, reality["short_id"], "%s outbound changed short_id", want.name)
	}
}

func TestParseLinksRejectsUnsafeXHTTPAllocationRanges(t *testing.T) {
	const prefix = "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=xhttp"
	const safe = prefix + "&xPaddingBytes=0-4096&sessionTable=hex&sessionLength=16-256"
	const post = prefix + "&scMaxEachPostBytes=1048577"
	const padding = prefix + "&xPaddingBytes=4097"
	const session = prefix + "&extra=%7B%22sessionTable%22%3A%22hex%22%2C%22sessionLength%22%3A%5B16%2C257%5D%7D"
	const invalid = prefix + "&xPaddingBytes=100--1"
	body := strings.Join([]string{padding, session, invalid, post, safe}, "\n")
	servers, err := Parse([]byte(body))
	require.NoError(t, err)
	require.Len(t, servers, 1)
	assert.Equal(t, safe, servers[0].Link)
}

func TestParseLinksHysteria2ServerPorts(t *testing.T) {
	const prefix = "hysteria2://test@a.example:"
	const valid = prefix + "20000-20127,20127-20254"
	const implicitUpperBound = prefix + "65280-"
	const base = prefix + "443"
	body := strings.Join([]string{
		prefix + "20000-20256",
		prefix + "20000-20127,20127-20255",
		prefix + "20255-20000",
		valid, implicitUpperBound, base,
	}, "\n")
	servers, err := Parse([]byte(body))
	require.NoError(t, err)
	require.Len(t, servers, 3)
	for i, want := range []string{valid, implicitUpperBound, base} {
		assert.Equal(t, want, servers[i].Link, "link %d", i)
	}
}

func TestParseBase64(t *testing.T) {
	list := vlessLink + "\n" + trojanLink + "\n"
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		body := enc.EncodeToString([]byte(list))
		servers, err := Parse([]byte(body))
		require.NoError(t, err)
		require.Len(t, servers, 2)
	}
}

// Unrecognized base64 text must keep the original oversized link-list error.
func TestParseUnrecognizedBase64KeepsOriginalError(t *testing.T) {
	body := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 800_000)))
	servers, err := Parse([]byte(body))
	assert.Empty(t, servers)
	require.Error(t, err)
	assert.True(t, strings.HasPrefix(err.Error(), "subscription link list could not be read:"), "error = %v", err)
}

func TestParseDeduplicates(t *testing.T) {
	renamed := strings.Replace(vlessLink, "#Server%20One", "#Renamed", 1)
	otherPassword := strings.Replace(trojanLink, "trojan://password@", "trojan://different@", 1)
	servers, err := Parse([]byte(strings.Join([]string{vlessLink, renamed, trojanLink, otherPassword}, "\n")))
	require.NoError(t, err)
	require.Len(t, servers, 3, "expected one server per unique profile")
}

func TestParseSingBoxJSON(t *testing.T) {
	body := `{"outbounds":[
		{"type":"vless","tag":"Node A","server":"a.example","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555"},
		{"type":"selector","tag":"auto","outbounds":["Node A"]},
		{"type":"direct","tag":"direct"},
		{"type":"shadowsocks","tag":"Node B","server":"b.example","server_port":8388,"method":"aes-128-gcm","password":"x"}
	]}`
	servers, err := Parse([]byte(body))
	require.NoError(t, err)
	require.Len(t, servers, 2, "groups should be excluded")
	assert.Equal(t, "Node A", servers[0].Name)
	assert.Empty(t, servers[0].Link)
	assert.NotContains(t, servers[0].Outbound, "tag", "tag must be stripped; the compiler assigns it from the connection ID")
}

func TestParseBareArray(t *testing.T) {
	body := `[{"type":"trojan","tag":"T","server":"t.example","server_port":443,"password":"p"}]`
	servers, err := Parse([]byte(body))
	require.NoError(t, err)
	require.Len(t, servers, 1)
	assert.Equal(t, "T", servers[0].Name)
}

func TestParseRejectsUnusableFeeds(t *testing.T) {
	_, err := Parse([]byte("   "))
	assert.Error(t, err, "empty body accepted")
	_, err = Parse([]byte("proxies:\n  - name: x"))
	assert.Error(t, err, "Clash YAML without a usable server accepted")
	_, err = Parse([]byte("no links here"))
	assert.Error(t, err, "body without links accepted")
	_, err = Parse([]byte("<!DOCTYPE html><html><body>login</body></html>"))
	assert.ErrorContains(t, err, "web page")
}

func TestProfileKeyStableAcrossRenames(t *testing.T) {
	a := Server{Link: vlessLink}
	b := Server{Link: strings.Replace(vlessLink, "#Server%20One", "#Other", 1)}
	assert.Equal(t, a.ProfileKey(), b.ProfileKey(), "fragment rename changed the profile key")
	c := Server{Link: strings.Replace(vlessLink, "example.com:443", "example.com:8443", 1)}
	assert.NotEqual(t, a.ProfileKey(), c.ProfileKey(), "port change kept the profile key")
	d := Server{Link: trojanLink}
	e := Server{Link: strings.Replace(trojanLink, "trojan://password@", "trojan://different@", 1)}
	assert.NotEqual(t, d.ProfileKey(), e.ProfileKey(), "password change kept the profile key")
}

func TestProfileKeyFallsBackToRawUnparsedLink(t *testing.T) {
	a := Server{Link: "bogus://broken"}
	b := Server{Link: "bogus://broken"}
	c := Server{Link: "bogus://other"}
	assert.Equal(t, a.ProfileKey(), b.ProfileKey(), "identical unparsed links have different profile keys")
	assert.NotEqual(t, a.ProfileKey(), c.ProfileKey(), "different unparsed links share a profile key")
}

func TestParseUserinfo(t *testing.T) {
	u := ParseUserinfo("upload=100; download=200; total=1000; expire=1700000000")
	require.NotNil(t, u)
	assert.Equal(t, int64(100), u.Upload)
	assert.Equal(t, int64(200), u.Download)
	assert.Equal(t, int64(1000), u.Total)
	assert.Equal(t, int64(1700000000), u.Expire)
	assert.Nil(t, ParseUserinfo(""), "empty header parsed")
	assert.Nil(t, ParseUserinfo("garbage"), "unrecognized header parsed")
	partial := ParseUserinfo("download=5; total=10")
	require.NotNil(t, partial)
	assert.Equal(t, int64(5), partial.Download)
	assert.Equal(t, int64(-1), partial.Upload)
}

func TestFetch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.NotEmpty(t, r.Header.Get("User-Agent"), "missing User-Agent")
		assert.Empty(t, r.Header.Get("X-Hwid"), "default fetch sent an installation ID")
		w.Header().Set("subscription-userinfo", "upload=1; download=2; total=3")
		w.Write([]byte(base64.StdEncoding.EncodeToString([]byte(vlessLink))))
	}))
	defer srv.Close()
	body, ui, err := Fetch(context.Background(), srv.URL, "", AllowLocalLiteral)
	require.NoError(t, err)
	require.NotNil(t, ui)
	assert.Equal(t, int64(3), ui.Total)
	servers, err := Parse(body)
	require.NoError(t, err)
	require.Len(t, servers, 1)
}

func TestFetchErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusForbidden)
	}))
	defer srv.Close()
	_, _, err := Fetch(context.Background(), srv.URL, "", AllowLocalLiteral)
	assert.Error(t, err, "HTTP 403 accepted")
	_, _, err = Fetch(context.Background(), "ftp://example.com", "", PublicOnly)
	assert.Error(t, err, "non-HTTP scheme accepted")
}

func TestFetchErrorDoesNotLeakURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(500 * time.Millisecond)
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, _, err := Fetch(ctx, srv.URL+"/sub/TOKEN-SECRET-123?token=TOKEN-SECRET-123", "", AllowLocalLiteral)
	require.Error(t, err, "expected a timeout error")
	// The error outlives the URL in the status API, journal, and exports.
	assert.NotContains(t, err.Error(), "TOKEN-SECRET-123", "fetch error leaks the provider token")
}

// TestLegacyJSONProfileKey checks that the 1.0 projection matches the key of
// the same raw outbound without the fields added by the 1.1 allowlist.
func TestLegacyJSONProfileKey(t *testing.T) {
	tests := []struct {
		name     string
		server   Server
		dropped  []string
		wantSame bool
	}{
		{
			name:   "link profile has no legacy projection",
			server: Server{Link: vlessLink},
		},
		{
			name: "link profile ignores outbound fields",
			server: Server{
				Link:     vlessLink,
				Outbound: map[string]any{"type": "vless", "server": "example.com", "network": "tcp"},
			},
		},
		{
			name:   "outbound without new fields keeps its key",
			server: Server{Outbound: map[string]any{"type": "vless", "server": "example.com", "server_port": 443}},
		},
		{
			name:   "unlisted type keeps a network field",
			server: Server{Outbound: map[string]any{"type": "wireguard", "network": "udp"}},
		},
		{
			name:    "vless drops network",
			server:  Server{Outbound: map[string]any{"type": "vless", "server": "example.com", "network": "tcp"}},
			dropped: []string{"network"},
		},
		{
			name:    "socks drops network",
			server:  Server{Outbound: map[string]any{"type": "socks", "server": "example.com", "network": "udp"}},
			dropped: []string{"network"},
		},
		{
			name: "hysteria2 drops both new fields",
			server: Server{Outbound: map[string]any{
				"type": "hysteria2", "server": "example.com",
				"hop_interval_max": "30s", "bbr_profile": "standard",
			}},
			dropped: []string{"hop_interval_max", "bbr_profile"},
		},
		{
			name: "hysteria2 drops only the present field",
			server: Server{Outbound: map[string]any{
				"type": "hysteria2", "server": "example.com", "bbr_profile": "standard",
			}},
			dropped: []string{"bbr_profile"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := tt.server.LegacyJSONProfileKey()
			if len(tt.dropped) == 0 {
				require.False(t, ok)
				require.Equal(t, [32]byte{}, got)
				return
			}
			require.True(t, ok, "LegacyJSONProfileKey() reported no legacy projection")
			legacy := maps.Clone(tt.server.Outbound)
			for _, field := range tt.dropped {
				require.Contains(t, tt.server.Outbound, field, "LegacyJSONProfileKey() removed %q from the caller's outbound", field)
				delete(legacy, field)
			}
			assert.Equal(t, (Server{Outbound: legacy}).ProfileKey(), got)
			assert.NotEqual(t, tt.server.ProfileKey(), got, "legacy key equals the current profile key")
		})
	}
}
