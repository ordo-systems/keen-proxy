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
)

const vlessLink = "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&sni=example.com&type=tcp#Server%20One"
const trojanLink = "trojan://password@example.net:443?security=tls#Server%20Two"

func TestParsePlainLinks(t *testing.T) {
	body := "# provider banner\n" + vlessLink + "\n\n" + trojanLink + "\n// comment\nnot a link\n"
	servers, err := Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 2 {
		t.Fatalf("got %d servers, want 2", len(servers))
	}
	if servers[0].Name != "Server One" || servers[0].Link != vlessLink {
		t.Errorf("first server: %+v", servers[0])
	}
	if servers[1].Name != "Server Two" {
		t.Errorf("second server: %+v", servers[1])
	}
}

func TestParseSkipsTUICSecurityNone(t *testing.T) {
	body := strings.Join([]string{
		"tuic://11111111-2222-3333-4444-555555555555:pw@tu.example:443?security=none#Broken",
		"hysteria2://pw@hy.example:443?security=none#BrokenHy2",
		"anytls://pw@any.example:443?security=none#BrokenAnyTLS",
		vlessLink,
	}, "\n")
	servers, err := Parse([]byte(body))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(servers) != 1 || servers[0].Link != vlessLink {
		t.Fatalf("expected only valid sibling link, got %+v", servers)
	}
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
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 2 || servers[0].Link != vless || servers[1].Link != trojan {
		t.Fatalf("Parse = %+v; want the VLESS and Trojan SpiderX links retained in order", servers)
	}
	for i, want := range []struct{ name, sni, sid string }{
		{"VLESS", "v.example", "ab"},
		{"Trojan", "t.example", "cd"},
	} {
		if servers[i].Name != want.name {
			t.Errorf("server %d name = %q, want %q", i, servers[i].Name, want.name)
		}
		o, err := servers[i].ParseOutbound()
		if err != nil {
			t.Fatalf("%s: ParseOutbound: %v", want.name, err)
		}
		tls, _ := o["tls"].(map[string]any)
		reality, _ := tls["reality"].(map[string]any)
		if tls == nil || reality == nil || tls["server_name"] != want.sni || reality["public_key"] != "PUBKEY" || reality["short_id"] != want.sid {
			t.Errorf("%s outbound changed other parameters: %#v", want.name, o)
		}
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
	if err != nil || len(servers) != 1 || servers[0].Link != safe {
		t.Fatalf("expected only the unchanged bounded link, got %v, %v", servers, err)
	}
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
	if err != nil || len(servers) != 3 {
		t.Fatalf("expected the two bounded hopping links and the base link, got %v, %v", servers, err)
	}
	for i, want := range []string{valid, implicitUpperBound, base} {
		if servers[i].Link != want {
			t.Errorf("link %d = %q, want %q", i, servers[i].Link, want)
		}
	}
}

func TestParseBase64(t *testing.T) {
	list := vlessLink + "\n" + trojanLink + "\n"
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		body := enc.EncodeToString([]byte(list))
		servers, err := Parse([]byte(body))
		if err != nil {
			t.Fatalf("%v: %v", enc, err)
		}
		if len(servers) != 2 {
			t.Fatalf("%v: got %d servers", enc, len(servers))
		}
	}
}

// Unrecognized base64 text must keep the original oversized link-list error.
func TestParseUnrecognizedBase64KeepsOriginalError(t *testing.T) {
	body := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 800_000)))
	servers, err := Parse([]byte(body))
	if len(servers) != 0 || err == nil || !strings.HasPrefix(err.Error(), "subscription link list could not be read:") {
		t.Fatalf("Parse() = %d servers, err=%v", len(servers), err)
	}
}

func TestParseDeduplicates(t *testing.T) {
	renamed := strings.Replace(vlessLink, "#Server%20One", "#Renamed", 1)
	otherPassword := strings.Replace(trojanLink, "trojan://password@", "trojan://different@", 1)
	servers, err := Parse([]byte(strings.Join([]string{vlessLink, renamed, trojanLink, otherPassword}, "\n")))
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 3 {
		t.Fatalf("expected one server per unique profile, got %d", len(servers))
	}
}

func TestParseSingBoxJSON(t *testing.T) {
	body := `{"outbounds":[
		{"type":"vless","tag":"Node A","server":"a.example","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555"},
		{"type":"selector","tag":"auto","outbounds":["Node A"]},
		{"type":"direct","tag":"direct"},
		{"type":"shadowsocks","tag":"Node B","server":"b.example","server_port":8388,"method":"aes-128-gcm","password":"x"}
	]}`
	servers, err := Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 2 {
		t.Fatalf("got %d servers, want 2 (groups excluded)", len(servers))
	}
	if servers[0].Name != "Node A" || servers[0].Link != "" {
		t.Errorf("first: %+v", servers[0])
	}
	if _, tagged := servers[0].Outbound["tag"]; tagged {
		t.Error("tag must be stripped; the compiler assigns it from the connection ID")
	}
}

func TestParseBareArray(t *testing.T) {
	body := `[{"type":"trojan","tag":"T","server":"t.example","server_port":443,"password":"p"}]`
	servers, err := Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 1 || servers[0].Name != "T" {
		t.Fatalf("got %+v", servers)
	}
}

func TestParseRejectsUnusableFeeds(t *testing.T) {
	if _, err := Parse([]byte("   ")); err == nil {
		t.Error("empty body accepted")
	}
	if _, err := Parse([]byte("proxies:\n  - name: x")); err == nil {
		t.Error("Clash YAML without a usable server accepted")
	}
	if _, err := Parse([]byte("no links here")); err == nil {
		t.Error("body without links accepted")
	}
	_, err := Parse([]byte("<!DOCTYPE html><html><body>login</body></html>"))
	if err == nil || !strings.Contains(err.Error(), "web page") {
		t.Errorf("HTML page: %v", err)
	}
}

func TestProfileKeyStableAcrossRenames(t *testing.T) {
	a := Server{Link: vlessLink}
	b := Server{Link: strings.Replace(vlessLink, "#Server%20One", "#Other", 1)}
	if a.ProfileKey() != b.ProfileKey() {
		t.Error("fragment rename changed the profile key")
	}
	c := Server{Link: strings.Replace(vlessLink, "example.com:443", "example.com:8443", 1)}
	if a.ProfileKey() == c.ProfileKey() {
		t.Error("port change kept the profile key")
	}
	d := Server{Link: trojanLink}
	e := Server{Link: strings.Replace(trojanLink, "trojan://password@", "trojan://different@", 1)}
	if d.ProfileKey() == e.ProfileKey() {
		t.Error("password change kept the profile key")
	}
}

func TestProfileKeyFallsBackToRawUnparsedLink(t *testing.T) {
	a := Server{Link: "bogus://broken"}
	b := Server{Link: "bogus://broken"}
	c := Server{Link: "bogus://other"}
	if a.ProfileKey() != b.ProfileKey() {
		t.Error("identical unparsed links have different profile keys")
	}
	if a.ProfileKey() == c.ProfileKey() {
		t.Error("different unparsed links share a profile key")
	}
}

func TestParseUserinfo(t *testing.T) {
	u := ParseUserinfo("upload=100; download=200; total=1000; expire=1700000000")
	if u == nil || u.Upload != 100 || u.Download != 200 || u.Total != 1000 || u.Expire != 1700000000 {
		t.Fatalf("got %+v", u)
	}
	if ParseUserinfo("") != nil {
		t.Error("empty header parsed")
	}
	if ParseUserinfo("garbage") != nil {
		t.Error("unrecognized header parsed")
	}
	partial := ParseUserinfo("download=5; total=10")
	if partial == nil || partial.Download != 5 || partial.Upload != -1 {
		t.Fatalf("partial: %+v", partial)
	}
}

func TestFetch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") == "" {
			t.Error("missing User-Agent")
		}
		if r.Header.Get("X-Hwid") != "" {
			t.Error("default fetch sent an installation ID")
		}
		w.Header().Set("subscription-userinfo", "upload=1; download=2; total=3")
		w.Write([]byte(base64.StdEncoding.EncodeToString([]byte(vlessLink))))
	}))
	defer srv.Close()
	body, ui, err := Fetch(context.Background(), srv.URL, "", AllowLocalLiteral)
	if err != nil {
		t.Fatal(err)
	}
	if ui == nil || ui.Total != 3 {
		t.Fatalf("userinfo: %+v", ui)
	}
	servers, err := Parse(body)
	if err != nil || len(servers) != 1 {
		t.Fatalf("parse: %v %d", err, len(servers))
	}
}

func TestFetchErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusForbidden)
	}))
	defer srv.Close()
	if _, _, err := Fetch(context.Background(), srv.URL, "", AllowLocalLiteral); err == nil {
		t.Error("HTTP 403 accepted")
	}
	if _, _, err := Fetch(context.Background(), "ftp://example.com", "", PublicOnly); err == nil {
		t.Error("non-HTTP scheme accepted")
	}
}

func TestFetchErrorDoesNotLeakURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(500 * time.Millisecond)
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, _, err := Fetch(ctx, srv.URL+"/sub/TOKEN-SECRET-123?token=TOKEN-SECRET-123", "", AllowLocalLiteral)
	if err == nil {
		t.Fatal("expected a timeout error")
	}
	// The error outlives the URL in the status API, journal, and exports.
	if strings.Contains(err.Error(), "TOKEN-SECRET-123") {
		t.Errorf("fetch error leaks the provider token: %v", err)
	}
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
				if ok || got != ([32]byte{}) {
					t.Fatalf("LegacyJSONProfileKey() = %x, %v; want zero key, false", got, ok)
				}
				return
			}
			if !ok {
				t.Fatal("LegacyJSONProfileKey() reported no legacy projection")
			}
			legacy := maps.Clone(tt.server.Outbound)
			for _, field := range tt.dropped {
				if _, present := tt.server.Outbound[field]; !present {
					t.Fatalf("LegacyJSONProfileKey() removed %q from the caller's outbound", field)
				}
				delete(legacy, field)
			}
			if want := (Server{Outbound: legacy}).ProfileKey(); got != want {
				t.Errorf("LegacyJSONProfileKey() = %x, want 1.0 key %x", got, want)
			}
			if got == tt.server.ProfileKey() {
				t.Error("legacy key equals the current profile key")
			}
		})
	}
}
