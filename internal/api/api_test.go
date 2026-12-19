package api

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/ordo-systems/keen-proxy/internal/demo"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/domain/stats"
	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription"
)

type fakeDaemon struct {
	cfg              *model.Config
	applied          *model.Config
	applyCalls       int
	failErr          error
	afterApply       func(*model.Config) error
	journals         journal.Set
	limits           []int
	pendingApply     string
	pendingRevision  string
	feedDaemon       *daemon.Daemon
	directSources    []daemon.DirectSourceAddress
	directSourcesErr error
}

func (f *fakeDaemon) Journal(k journal.Kind) *journal.Journal { return f.journals[k] }
func (f *fakeDaemon) Mask() func(string) string               { return journal.Masker(f.cfg) }
func (f *fakeDaemon) NoTokenFrom() []netip.Prefix {
	// Mirror Daemon.NoTokenFrom, which tolerates a missing startup snapshot.
	if f.cfg == nil {
		return nil
	}
	return f.cfg.API.NoTokenPrefixes()
}

func (f *fakeDaemon) Config() *model.Config { return f.cfg }
func (f *fakeDaemon) Apply(ctx context.Context, c *model.Config) error {
	f.applyCalls++
	if f.failErr != nil {
		return f.failErr
	}
	if err := daemon.CheckPanelAccess(ctx, f.cfg, c); err != nil {
		return err
	}
	if err := c.Validate(); err != nil {
		return err
	}
	f.applied, f.cfg = c, c
	if f.afterApply != nil {
		return f.afterApply(c)
	}
	return nil
}
func (f *fakeDaemon) Status(context.Context) daemon.Status { return daemon.Status{Mode: "redirect"} }
func (f *fakeDaemon) FirewallStatus(context.Context) daemon.FirewallStatus {
	return daemon.FirewallStatus{State: "unknown"}
}
func (f *fakeDaemon) DirectSources() ([]daemon.DirectSourceAddress, error) {
	return f.directSources, f.directSourcesErr
}
func (f *fakeDaemon) FetchSubscription(ctx context.Context, url string, sendHWID bool, userAgent string, policy subscription.DestinationPolicy) ([]byte, *subscription.Userinfo, error) {
	if f.feedDaemon == nil {
		if sendHWID {
			return nil, nil, errors.New("test requires a subscription identity store")
		}
		return subscription.FetchWithUserAgent(ctx, url, "", userAgent, policy)
	}
	return f.feedDaemon.FetchSubscription(ctx, url, sendHWID, userAgent, policy)
}
func (f *fakeDaemon) RefreshSubscription(_ context.Context, id string) error {
	if f.cfg.SubscriptionByID(id) == nil {
		return errors.New("unknown subscription")
	}
	return nil
}
func (f *fakeDaemon) ApplyPendingSubscription(_ context.Context, id, configRevision, pendingRevision string) error {
	if configRevision == "" || configRevision != f.cfg.Revision {
		return daemon.ErrStaleRevision
	}
	if f.cfg.SubscriptionByID(id) == nil {
		return errors.New("unknown subscription")
	}
	if id != f.pendingApply || pendingRevision == "" || pendingRevision != f.pendingRevision {
		return daemon.ErrStaleRevision
	}
	return nil
}
func (f *fakeDaemon) Devices() []daemon.Device {
	return []daemon.Device{{MAC: "aa:bb:cc:dd:ee:ff", IP: "192.168.7.10"}}
}

func (f *fakeDaemon) NDMSPolicy() daemon.NDMSPolicyStatus {
	return daemon.NDMSPolicyStatus{State: "ready", Policies: []daemon.NDMSPolicy{}}
}

func (f *fakeDaemon) Stats(bool) stats.Snapshot { return stats.Snapshot{} }
func (f *fakeDaemon) Hosts(_, _ string, limit int) ([]stats.Host, int) {
	f.limits = append(f.limits, limit)
	return []stats.Host{{Host: "youtube.com", Down: 10}}, 1
}

func newServer() (*Server, *fakeDaemon) {
	cfg := &model.Config{}
	cfg.Defaults()
	d := &fakeDaemon{cfg: cfg, journals: journal.NewSet("")}
	ui := fstest.MapFS{"index.html": {Data: []byte("<div id=app>")}, "assets/app.js": {Data: []byte("js")}}
	return &Server{D: d, Token: "secret", UI: ui}, d
}

// routerHost is the Host a browser sends when the panel is opened by router address.
const routerHost = "192.168.7.1:8086"

// routerOrigin is the panel's own origin for same-origin request checks.
const routerOrigin = "http://" + routerHost

func do(t *testing.T, h http.Handler, method, path, body, token, remote string) *httptest.ResponseRecorder {
	t.Helper()
	return doAt(t, h, routerHost, method, path, body, token, remote)
}

// doAt sends a request with the Host header a browser derives from the panel URL.
func doAt(t *testing.T, h http.Handler, host, method, path, body, token, remote string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Host = host
	r.RemoteAddr = remote
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

const lan = "192.168.7.88:5000"

func TestAuthAndLANOnly(t *testing.T) {
	s, _ := newServer()
	h := s.Handler()
	if c := do(t, h, "GET", "/api/status", "", "", lan).Code; c != http.StatusUnauthorized {
		t.Errorf("without token: %d", c)
	}
	if c := do(t, h, "GET", "/api/status", "", "wrong", lan).Code; c != http.StatusUnauthorized {
		t.Errorf("invalid token: %d", c)
	}
	if c := do(t, h, "GET", "/api/status", "", "secret", lan).Code; c != http.StatusOK {
		t.Errorf("with token: %d", c)
	}
	if c := do(t, h, "GET", "/api/status", "", "secret", "8.8.8.8:1234").Code; c != http.StatusForbidden {
		t.Errorf("from the internet: %d", c)
	}
}

func TestNoTokenFrom(t *testing.T) {
	s, d := newServer()
	d.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
	h := s.Handler()
	if c := do(t, h, "GET", "/api/status", "", "", lan).Code; c != http.StatusOK {
		t.Errorf("from trusted network without token: %d", c)
	}
	if c := do(t, h, "GET", "/api/status", "", "", "10.1.30.5:4000").Code; c != http.StatusUnauthorized {
		t.Errorf("from another network without token: %d", c)
	}
	// A forwarding header cannot turn an untrusted peer into a trusted address.
	r := httptest.NewRequest("GET", "/api/status", nil)
	r.RemoteAddr = "10.1.30.5:4000"
	r.Header.Set("X-Forwarded-For", "192.168.7.20")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("X-Forwarded-For: %d", rec.Code)
	}

	var sess map[string]any
	do(t, h, "GET", "/api/session?open=1", "", "", lan) // Reopening within an hour is not a new login.
	json.Unmarshal(do(t, h, "GET", "/api/session?open=1", "", "", lan).Body.Bytes(), &sess)
	if sess["authed"] != true || sess["trusted"] != true || sess["network"] != "192.168.7.0/24" {
		t.Errorf("session from trusted network: %v", sess)
	}
	json.Unmarshal(do(t, h, "GET", "/api/session", "", "", "10.1.30.5:4000").Body.Bytes(), &sess)
	if sess["authed"] != false || sess["trusted"] != false {
		t.Errorf("session from untrusted network: %v", sess)
	}
	if p := d.journals[journal.Audit].Find(journal.Query{Text: "without token"}, nil); len(p.Entries) != 1 {
		t.Errorf("tokenless login in audit: %d", len(p.Entries))
	}
}

func TestTrustedNetworkRequiresLocalHost(t *testing.T) {
	s, d := newServer()
	d.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
	h := s.Handler()
	for _, tc := range []struct {
		host string
		want int
	}{
		{"192.168.7.1:8086", http.StatusOK},
		{"192.168.7.1", http.StatusOK},
		{"[fe80::1%br0]:8086", http.StatusOK},
		{"localhost:8086", http.StatusOK},
		{"panel.localhost:8086", http.StatusOK},
		{"Router.LAN:8086", http.StatusOK},
		{"keenetic.local", http.StatusOK},
		{"gw.home.arpa:8086", http.StatusOK},
		{"box.internal:8086", http.StatusOK},
		// Any web page can rebind a public name to the router address. A name
		// without dots can be a public DNS apex (RFC 7085), so it is not local.
		{"rebind.example:8086", http.StatusUnauthorized},
		{"router:8086", http.StatusUnauthorized},
		{"ai", http.StatusUnauthorized},
		{"rebind.example.:8086", http.StatusUnauthorized},
		{"lan.example.com", http.StatusUnauthorized},
		{"x.notlocal:8086", http.StatusUnauthorized},
		{"", http.StatusUnauthorized},
	} {
		if c := doAt(t, h, tc.host, "GET", "/api/config", "", "", lan).Code; c != tc.want {
			t.Errorf("Host %q without token: %d, want %d", tc.host, c, tc.want)
		}
	}
	if c := doAt(t, h, "rebind.example:8086", "GET", "/api/config", "", "secret", lan).Code; c != http.StatusOK {
		t.Errorf("token under a public Host: %d", c)
	}
	var sess map[string]any
	json.Unmarshal(doAt(t, h, "rebind.example:8086", "GET", "/api/session", "", "", lan).Body.Bytes(), &sess)
	if sess["authed"] != false || sess["trusted"] != false {
		t.Errorf("session under a public Host: %v", sess)
	}
}

func TestPanelAccessChangeRequiresToken(t *testing.T) {
	api := func(listen, tokenFile, fields string) string {
		return `"api":{"listen":"` + listen + `","token_file":"` + tokenFile + `"` + fields + `}`
	}
	const trusted = `,"no_token_from":["192.168.7.0/24"]`
	const cert = `,"tls_cert_file":"/etc/panel/cert.pem"`
	const key = `,"tls_key_file":"/etc/panel/key.pem"`
	for _, tc := range []struct {
		name, api, token string
		want             int
	}{
		{"unchanged without token", api("0.0.0.0:8086", "/opt/etc/keenproxy/token", trusted), "", http.StatusOK},
		{"token file without token", api("0.0.0.0:8086", "/etc/hostname", trusted), "", http.StatusForbidden},
		{"listener without token", api("0.0.0.0:9000", "/opt/etc/keenproxy/token", trusted), "", http.StatusForbidden},
		{"TLS without token", api("0.0.0.0:8086", "/opt/etc/keenproxy/token", trusted+cert+key), "", http.StatusForbidden},
		{"TLS with token", api("0.0.0.0:8086", "/opt/etc/keenproxy/token", trusted+cert+key), "secret", http.StatusOK},
		{"incomplete TLS with token", api("0.0.0.0:8086", "/opt/etc/keenproxy/token", trusted+cert), "secret", http.StatusUnprocessableEntity},
		{"wider network without token", api("0.0.0.0:8086", "/opt/etc/keenproxy/token", `,"no_token_from":["0.0.0.0/0"]`), "", http.StatusForbidden},
		{"removed network without token", api("0.0.0.0:8086", "/opt/etc/keenproxy/token", ""), "", http.StatusForbidden},
		{"token file with token", api("0.0.0.0:8086", "/etc/hostname", trusted), "secret", http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, d := newServer()
			d.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
			body := "{" + tc.api + `,"groups":[{"name":"g","target":"direct","entries":["example.com"]}]}`
			w := do(t, s.Handler(), http.MethodPut, "/api/config", body, tc.token, lan)
			if w.Code != tc.want {
				t.Fatalf("PUT: %d %s", w.Code, w.Body)
			}
			var refusal struct{ Error, Code string }
			if tc.want == http.StatusForbidden && (json.Unmarshal(w.Body.Bytes(), &refusal) != nil ||
				refusal.Code != "panel_token_required" || !strings.Contains(refusal.Error, "panel token required")) {
				t.Errorf("refusal does not carry the token requirement code: %s", w.Body)
			}
			if committed := d.applied != nil; committed != (tc.want == http.StatusOK) {
				t.Errorf("committed: %v", committed)
			}
		})
	}
}

func TestDemoRefusesTokenlessPanelAccessChange(t *testing.T) {
	cfg := &model.Config{}
	cfg.Defaults()
	cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
	d := demo.New(cfg)
	s := &Server{D: d, Token: "secret", UI: fstest.MapFS{"index.html": {Data: []byte("<div id=app>")}}}
	body := `{"api":{"listen":"0.0.0.0:8086","token_file":"/etc/hostname","no_token_from":["192.168.7.0/24"]}}`
	if w := do(t, s.Handler(), http.MethodPut, "/api/config", body, "", lan); w.Code != http.StatusForbidden {
		t.Fatalf("tokenless demo PUT changing panel access: %d %s", w.Code, w.Body)
	}
	if got := d.Config().API.TokenFile; got != "/opt/etc/keenproxy/token" {
		t.Fatalf("demo token file changed to %q", got)
	}
}

func TestStatusIncludesRunningBuild(t *testing.T) {
	s, _ := newServer()
	w := do(t, s.Handler(), "GET", "/api/status", "", "secret", lan)
	var got struct {
		Mode  string `json:"mode"`
		Build struct {
			Variant string `json:"variant"`
			Arch    string `json:"arch"`
		} `json:"build"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusOK || got.Mode != "redirect" || got.Build.Arch != runtime.GOARCH ||
		(got.Build.Variant != "full" && got.Build.Variant != "lite") {
		t.Fatalf("status did not include the running build: %d %s", w.Code, w.Body)
	}
}

func TestPutConfig(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	body := `{"groups":[{"name":"g","target":"direct","entries":["example.com"]}]}`
	w := do(t, h, "PUT", "/api/config", body, "secret", lan)
	if w.Code != http.StatusOK || d.applied == nil || d.applied.Groups[0].Entries[0] != "example.com" {
		t.Fatalf("PUT: %d %s", w.Code, w.Body)
	}
	bad := `{"groups":[{"name":"g","target":"nowhere","entries":["example.com"]}]}`
	w = do(t, h, "PUT", "/api/config", bad, "secret", lan)
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "nowhere") {
		t.Errorf("invalid configuration: %d %s", w.Code, w.Body)
	}
	w = do(t, h, "PUT", "/api/config", `{"unknown":1}`, "secret", lan)
	if w.Code != http.StatusBadRequest {
		t.Errorf("unknown field: %d", w.Code)
	}
	d.failErr = errors.New("sing-box rejected")
	w = do(t, h, "PUT", "/api/config", body, "secret", lan)
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "sing-box") {
		t.Errorf("apply error: %d %s", w.Code, w.Body)
	}
}

func TestPutConfigOpaqueRevision(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	body := `{"revision":"boot-4:2","groups":[{"name":"g","target":"direct","entries":["example.com"]}]}`
	w := do(t, h, http.MethodPut, "/api/config", body, "secret", lan)
	if w.Code != http.StatusOK || d.applied == nil || d.applied.Revision != "boot-4:2" {
		t.Fatalf("PUT did not forward the exact revision: %d %s", w.Code, w.Body.String())
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("PUT response contains secrets and must not be stored")
	}
	read := do(t, h, http.MethodGet, "/api/config", "", "secret", lan)
	if read.Code != http.StatusOK || read.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("config GET must not be stored: %d %q", read.Code, read.Header().Get("Cache-Control"))
	}
	var version struct {
		Revision string `json:"revision"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &version); err != nil || version.Revision != "boot-4:2" {
		t.Fatalf("PUT response did not carry the opaque revision: %s", w.Body.String())
	}
	d.failErr = daemon.ErrStaleConfig
	w = do(t, h, http.MethodPut, "/api/config", body, "secret", lan)
	if w.Code != http.StatusConflict {
		t.Fatalf("stale PUT: %d %s", w.Code, w.Body.String())
	}
}

func TestPutConfigReturnsCommittedConfigWhileSavePending(t *testing.T) {
	s, d := newServer()
	d.cfg.Revision = "boot-4:2"
	d.afterApply = func(cfg *model.Config) error {
		cfg.Revision = "boot-4:3"
		cfg.Groups[0].Entries[0] = "canonical.example"
		// A background commit can publish a newer snapshot before the PUT responds.
		next := *cfg
		next.Revision = "boot-4:4"
		next.Groups = []model.Group{{Name: "g", Target: "direct", Entries: []string{"later.example"}}}
		d.cfg = &next
		return errors.Join(daemon.ErrConfigNotSaved, errors.New("read-only file system"))
	}

	body := `{"revision":"boot-4:2","groups":[{"name":"g","target":"direct","entries":["example.com"]}]}`
	w := do(t, s.Handler(), http.MethodPut, "/api/config", body, "secret", lan)
	if w.Code != http.StatusOK {
		t.Fatalf("live configuration with failed save: %d %s", w.Code, w.Body)
	}
	var cfg model.Config
	if err := json.Unmarshal(w.Body.Bytes(), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Revision != "boot-4:3" || len(cfg.Groups) != 1 || !slices.Equal(cfg.Groups[0].Entries, []string{"canonical.example"}) {
		t.Fatalf("PUT did not return the canonical committed configuration: %s", w.Body)
	}
}

func TestConfigRequestJSON(t *testing.T) {
	routes := []struct {
		method, path string
		invalidCode  int
	}{
		{http.MethodPut, "/api/config", http.StatusBadRequest},
		{http.MethodPost, "/api/config/validate", http.StatusUnprocessableEntity},
	}
	tests := []struct {
		name, body string
		valid      bool
	}{
		{"null", "null", false},
		{"array", "[]", false},
		{"unknown field", `{"unknown":1}`, false},
		{"second JSON value", "{}\n{}", false},
		{"invalid suffix", "{} x", false},
		{"oversize whitespace", "{}" + strings.Repeat(" ", daemon.MaxConfigJSONBytes-1), false},
		{"empty object", " \t{}\r\n", true},
		{"configuration", `{"groups":[{"name":"g","target":"direct","entries":["example.com"]}]}`, true},
	}
	for _, route := range routes {
		t.Run(route.method, func(t *testing.T) {
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					s, d := newServer()
					before := d.cfg
					w := do(t, s.Handler(), route.method, route.path, tt.body, s.Token, lan)
					wantCode, wantCalls := route.invalidCode, 0
					if tt.valid {
						wantCode = http.StatusOK
						if route.method == http.MethodPut {
							wantCalls = 1
						}
					}
					if w.Code != wantCode {
						t.Errorf("status = %d, want %d: %s", w.Code, wantCode, w.Body)
					}
					if route.method == http.MethodPost && tt.valid {
						var got map[string]any
						if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || len(got) != 1 || got["ok"] != true {
							t.Errorf("validation acknowledgment = %s (%v), want {\"ok\":true}", w.Body, err)
						}
					}
					if d.applyCalls != wantCalls {
						t.Errorf("Apply calls = %d, want %d", d.applyCalls, wantCalls)
					}
					if wantCalls == 0 && d.cfg != before {
						t.Error("current configuration changed")
					}
				})
			}
		})
	}
}

func TestParseLink(t *testing.T) {
	s, _ := newServer()
	w := do(t, s.Handler(), "POST", "/api/links/parse", "{\"link\":\"trojan://pw@tr.example.com:443#\u041c\u043e\u0439\"}", "secret", lan)
	var got map[string]any
	json.Unmarshal(w.Body.Bytes(), &got)
	if w.Code != 200 || got["protocol"] != "trojan" || got["name"] != "\u041c\u043e\u0439" || got["server"] != "tr.example.com" {
		t.Errorf("parse: %d %v", w.Code, got)
	}
	w = do(t, s.Handler(), "POST", "/api/links/parse", `{"link":"vless://u@h:1?type=xhttp"}`, "secret", lan)
	json.Unmarshal(w.Body.Bytes(), &got)
	transport, _ := got["transport"].(map[string]any)
	if w.Code != 200 || got["type"] != "link" || got["protocol"] != "vless" || transport["type"] != "xhttp" {
		t.Errorf("xhttp preview: %d %v", w.Code, got)
	}
	w = do(t, s.Handler(), "POST", "/api/links/parse", `{"link":"vless://u@h:1?type=nope"}`, "secret", lan)
	if w.Code != http.StatusUnprocessableEntity {
		t.Errorf("invalid transport: %d %s", w.Code, w.Body)
	}
	for _, tc := range []struct{ name, link, wantName string }{
		{"no fragment", ttPreviewLink(), "Finland"},
		{"escaped fragment", ttPreviewLink() + "#Escaped%20Name", "Escaped Name"},
		{"empty fragment", ttPreviewLink() + "#", "Finland"},
		{"malformed fragment", ttPreviewLink() + "#%zz", "Finland"},
	} {
		w = do(t, s.Handler(), "POST", "/api/links/parse", `{"link":"`+tc.link+`"}`, "secret", lan)
		var preview map[string]any
		json.Unmarshal(w.Body.Bytes(), &preview)
		want := map[string]any{
			"type": "link", "name": tc.wantName, "protocol": "trusttunnel",
			"server": "203.0.113.50", "port": float64(443), "tls": true,
		}
		if w.Code != http.StatusOK || !reflect.DeepEqual(preview, want) {
			t.Errorf("tt preview %s: %d %v, want %v", tc.name, w.Code, preview, want)
		}
	}
	wantRejected := map[string]any{"error": "client_random_prefix is not supported; a server with that rule drops the TLS handshake. Export a link without client_random rules"}
	bad := do(t, s.Handler(), "POST", "/api/links/parse", `{"link":"`+ttPreviewLink(ttField{0x0B, "aa"})+"#IgnoredName"+`"}`, "secret", lan)
	var rejected map[string]any
	err := json.Unmarshal(bad.Body.Bytes(), &rejected)
	if err != nil || bad.Code != http.StatusUnprocessableEntity || !reflect.DeepEqual(rejected, wantRejected) {
		t.Errorf("invalid tt preview: %d %v (%v), want 422 %v", bad.Code, rejected, err, wantRejected)
	}
}

type ttField struct {
	tag byte
	val string
}

func ttPreviewLink(extra ...ttField) string {
	var b []byte
	field := func(tag byte, v string) { b = append(append(b, tag, byte(len(v))), v...) }
	field(0x01, "vpn.example.com")
	field(0x02, "203.0.113.50:443")
	field(0x05, "user")
	field(0x06, "pass")
	field(0x0C, "Finland")
	for _, f := range extra {
		field(f.tag, f.val)
	}
	return "tt://?" + base64.RawURLEncoding.EncodeToString(b)
}

func TestLegacyTrustTunnelMixIsRejected(t *testing.T) {
	s, d := newServer()
	body := `{"connections":[{"id":"tt","type":"trusttunnel","link":"tt://?one","trusttunnel":{"link":"tt://?two","binary":"/opt/bin/trusttunnel_client"}}]}`
	w := do(t, s.Handler(), "PUT", "/api/config", body, "secret", lan)
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "conflicts") {
		t.Fatalf("raw API: %d %s", w.Code, w.Body)
	}
	if d.applied != nil {
		t.Fatal("mixed payload was applied")
	}
	yaml := `{"yaml":"connections:\n  - {id: tt, type: link, link: 'tt://?one', trusttunnel: {link: 'tt://?two'}}\n"}`
	w = do(t, s.Handler(), "POST", "/api/config/import", yaml, "secret", lan)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "conflicts") {
		t.Fatalf("yaml import: %d %s", w.Code, w.Body)
	}
}

func TestUIFallback(t *testing.T) {
	s, _ := newServer()
	h := s.Handler()
	for _, p := range []string{"/", "/connections", "/lists/whitelist"} {
		w := do(t, h, "GET", p, "", "", lan)
		if w.Code != 200 || !strings.Contains(w.Body.String(), "id=app") {
			t.Errorf("%s: %d %q", p, w.Code, w.Body.String())
		}
	}
	if w := do(t, h, "GET", "/assets/app.js", "", "", lan); w.Body.String() != "js" || !strings.Contains(w.Header().Get("Cache-Control"), "immutable") {
		t.Errorf("assets: %q %q", w.Body.String(), w.Header().Get("Cache-Control"))
	}
	if w := do(t, h, "GET", "/api/nope", "", "secret", lan); w.Code != 404 {
		t.Errorf("unknown API: %d", w.Code)
	}
}

func TestStatsEndpoints(t *testing.T) {
	s, _ := newServer()
	if w := do(t, s.Handler(), "GET", "/api/stats?series=1", "", "secret", lan); w.Code != 200 || !strings.Contains(w.Body.String(), "outbounds") {
		t.Errorf("stats: %d %s", w.Code, w.Body)
	}
	if w := do(t, s.Handler(), "GET", "/api/stats/hosts?tag=fi", "", "secret", lan); w.Code != 200 || !strings.Contains(w.Body.String(), "youtube.com") {
		t.Errorf("hosts: %d %s", w.Code, w.Body)
	}
}

// The panel requests a short preview, then every retained host; invalid limits keep the old default.
func TestHostsLimit(t *testing.T) {
	s, d := newServer()
	for _, l := range []string{"10", strconv.Itoa(stats.MaxHosts), strconv.Itoa(stats.MaxHosts + 1), "0", "x"} {
		if w := do(t, s.Handler(), "GET", "/api/stats/hosts?tag=fi&limit="+l, "", "secret", lan); w.Code != 200 {
			t.Fatalf("limit %s: %d", l, w.Code)
		}
	}
	want := []int{10, stats.MaxHosts, 200, 200, 200}
	if !slices.Equal(d.limits, want) {
		t.Errorf("limits %v, want %v", d.limits, want)
	}
}

func TestJournalEndpoints(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	do(t, h, "POST", "/api/login", `{"token":"nope"}`, "", lan)
	do(t, h, "POST", "/api/login", `{"token":"secret"}`, "", lan)
	d.journals[journal.System].Add(journal.Entry{Level: "WARN", Source: "keenproxy", Message: "token secret appeared in message"})

	w := do(t, h, "GET", "/api/journal/audit?result=error", "", "secret", lan)
	var page journal.Page
	json.Unmarshal(w.Body.Bytes(), &page)
	if w.Code != http.StatusOK || len(page.Entries) != 1 || !strings.Contains(page.Entries[0].Details, "192.168.7.88") {
		t.Errorf("login audit: %d %s", w.Code, w.Body)
	}
	if !slices.Contains(page.Facets["result"], "ok") {
		t.Errorf("filter values: %v", page.Facets)
	}
	if c := do(t, h, "GET", "/api/journal/nope", "", "secret", lan).Code; c != http.StatusNotFound {
		t.Errorf("unknown journal: %d", c)
	}
	w = do(t, h, "GET", "/api/journal/system/export?since=1h", "", "secret", lan)
	if !strings.Contains(w.Header().Get("Content-Disposition"), "keenproxy-system-") || strings.Contains(w.Body.String(), "secret") ||
		!strings.Contains(w.Body.String(), "appeared in message") {
		t.Errorf("export: %q\n%s", w.Header().Get("Content-Disposition"), w.Body)
	}
}

// Export redacts a short panel token and a configured secret from the same
// message while preserving surrounding text.
func TestJournalExportRedactsShortPanelTokenAndConfiguredSecret(t *testing.T) {
	const (
		token      = "q7z4"
		configured = "synthetic-configured-secret-value-2026"
	)
	s, d := newServer()
	s.Token = token
	d.cfg.Connections = []model.Connection{{Outbound: map[string]any{"password": configured}}}
	d.journals[journal.System].Add(journal.Entry{Level: "WARN", Source: "keenproxy", Message: "prefix " + token + " middle " + configured + " suffix"})
	w := do(t, s.Handler(), "GET", "/api/journal/system/export?since=1h", "", token, lan)
	got := w.Body.String()
	if w.Code != http.StatusOK || strings.Contains(got, token) || strings.Contains(got, configured) ||
		!strings.Contains(got, "prefix ••• middle ••• suffix") {
		t.Fatalf("journal export status = %d, redaction or surrounding text mismatch", w.Code)
	}
}

func TestJournalGenerationMatchesStream(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	w := do(t, h, "GET", "/api/journal/system", "", "secret", lan)
	var page journal.Page
	if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil || page.Generation == "" || len(page.Entries) != 0 {
		t.Fatalf("empty page generation: %d %s (%v)", w.Code, w.Body, err)
	}
	if other := journal.New(journal.Options{}).Find(journal.Query{}, nil).Generation; other == page.Generation {
		t.Fatal("different journals share a generation")
	}
	server := httptest.NewServer(h)
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/api/journal/system/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer secret")
	resp, err := server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("stream status: %d", resp.StatusCode)
	}
	messages := []string{"first stream record", "second stream record", "third stream record"}
	for _, message := range messages {
		d.journals[journal.System].Add(journal.Entry{Message: message})
	}
	scanner := bufio.NewScanner(resp.Body)
	if !scanner.Scan() || scanner.Text() != ": ok" || !scanner.Scan() || scanner.Text() != "" {
		t.Fatalf("expected initial SSE comment and separator: %q (%v)", scanner.Text(), scanner.Err())
	}
	for _, message := range messages {
		if !scanner.Scan() || scanner.Text() != "id: "+page.Generation || !scanner.Scan() {
			t.Fatalf("expected event ID and data for %q: %q (%v)", message, scanner.Text(), scanner.Err())
		}
		data, ok := strings.CutPrefix(scanner.Text(), "data: ")
		var event struct {
			journal.Entry
			Generation string `json:"generation"`
		}
		if err := json.Unmarshal([]byte(data), &event); !ok || err != nil || event.Generation != page.Generation || event.Message != message || event.ID == 0 {
			t.Fatalf("invalid event for %q: %q (%v)", message, data, err)
		}
		if !scanner.Scan() || scanner.Text() != "" {
			t.Fatalf("missing event separator after %q", message)
		}
	}
}

func TestJournalQUICCancelFilter(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	cancel := "connection: connection upload closed: stream 276 canceled by remote with error code 0"
	entries := []journal.Entry{
		{Level: "ERROR", Source: "sing-box", Message: "connection: connection upload closed: i/o timeout"},
		{Level: "ERROR", Source: "sing-box", Message: strings.TrimSuffix(cancel, "0") + "1"},
		{Level: "ERROR", Source: "keenproxy", Message: cancel},
		{Level: "ERROR", Source: "sing-box", Message: cancel + ": more context"},
		{Level: "ERROR", Source: "sing-box", Message: cancel},
		{Level: "ERROR", Source: "sing-box", Message: strings.Replace(cancel, "upload", "download", 1)},
	}
	for _, e := range entries {
		d.journals[journal.System].Add(e)
	}
	page := func(query string) journal.Page {
		t.Helper()
		w := do(t, h, "GET", "/api/journal/system"+query, "", "secret", lan)
		var p journal.Page
		if err := json.Unmarshal(w.Body.Bytes(), &p); w.Code != http.StatusOK || err != nil {
			t.Fatalf("journal: %d %s", w.Code, w.Body)
		}
		return p
	}
	p := page("?hide_quic_cancel=1&level=ERROR&limit=2")
	if len(p.Entries) != 2 || !p.HasMore || p.Entries[0].Message != entries[3].Message || p.Entries[1].Source != "keenproxy" {
		t.Fatalf("first filtered page: %+v", p)
	}
	p = page("?hide_quic_cancel=1&level=ERROR&limit=2&before=" + strconv.FormatUint(p.Entries[1].ID, 10))
	if len(p.Entries) != 2 || p.HasMore || p.Entries[0].Message != entries[1].Message || p.Entries[1].Message != entries[0].Message {
		t.Fatalf("second filtered page: %+v", p)
	}
	p = page("")
	if len(p.Entries) != len(entries) || p.Entries[1].Message != cancel || p.Entries[1].Level != "ERROR" {
		t.Fatalf("unfiltered page: %+v", p)
	}
	w := do(t, h, "GET", "/api/journal/system/export?since=1h&hide_quic_cancel=1", "", "secret", lan)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "ERROR  sing-box  "+cancel+"\n") {
		t.Fatalf("export did not retain the original error: %d %s", w.Code, w.Body)
	}
}

// bodyReader counts Read calls so a test can prove a handler never consumed a
// rejected request body.
type bodyReader struct {
	r     io.Reader
	reads int
}

func (b *bodyReader) Read(p []byte) (int, error) {
	b.reads++
	return b.r.Read(p)
}

// guardProbe counts the guarded daemon calls so a test can prove a handler
// either reached its operation or stopped at the browser guard.
type guardProbe struct {
	*fakeDaemon
	calls int
}

func (p *guardProbe) RefreshDomains(context.Context, []string, bool) (daemon.DomainStatus, error) {
	p.calls++
	return daemon.DomainStatus{}, nil
}

func (p *guardProbe) GeoDatabases() []daemon.GeoDatabaseInfo { return nil }

func (p *guardProbe) UpdateGeo(context.Context, string) error {
	p.calls++
	return nil
}

func (p *guardProbe) LookupGeo(netip.Addr, string) (daemon.GeoLookup, error) {
	return daemon.GeoLookup{}, nil
}

func (p *guardProbe) DiagnosticChecks(context.Context, string) (daemon.DiagnosticReport, error) {
	p.calls++
	return daemon.DiagnosticReport{}, nil
}

// TestTokenExemptPostsRequireSameOriginJSON pins the browser guard on POST
// routes whose body reaches engine construction, network queries, or downloads.
// A token-exempt peer is admitted by s.auth, so a cross-site page posting a
// CORS-simple text/plain body must be refused before the body is used and
// before the route's operation runs.
func TestTokenExemptPostsRequireSameOriginJSON(t *testing.T) {
	routes := []struct {
		path, body string
		// calls is the number of guarded daemon operations an accepted request
		// performs. Draft validation is served locally, so it expects none.
		calls int
	}{
		{"/api/config/validate", "{}", 0},
		{"/api/domains/resolve", `{"names":["example.com"],"preview":true}`, 1},
		{"/api/geoip/update", `{"id":""}`, 1},
		{"/api/diagnostics/check", `{"connection":"one"}`, 1},
	}
	cases := []struct {
		name, fetchSite, origin, contentType string
		status                               int
	}{
		{"cross-site fetch metadata", "cross-site", "", "text/plain", http.StatusForbidden},
		{"foreign origin", "", "https://attacker.example", "text/plain", http.StatusForbidden},
		{"foreign origin with JSON", "", "https://attacker.example", "application/json", http.StatusForbidden},
		{"same-origin text body", "same-origin", routerOrigin, "text/plain", http.StatusUnsupportedMediaType},
		{"missing content type", "", "", "", http.StatusUnsupportedMediaType},
		{"same-origin JSON", "same-origin", routerOrigin, "application/json", http.StatusOK},
	}
	for _, route := range routes {
		for _, tc := range cases {
			t.Run(route.path+"/"+tc.name, func(t *testing.T) {
				s, d := newServer()
				d.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
				d.cfg.Connections = []model.Connection{{ID: "one"}}
				probe := &guardProbe{fakeDaemon: d}
				s.D = probe
				body := &bodyReader{r: strings.NewReader(route.body)}
				r := httptest.NewRequest(http.MethodPost, route.path, body)
				r.Host, r.RemoteAddr = routerHost, lan
				for header, value := range map[string]string{"Sec-Fetch-Site": tc.fetchSite, "Origin": tc.origin, "Content-Type": tc.contentType} {
					if value != "" {
						r.Header.Set(header, value)
					}
				}
				w := httptest.NewRecorder()
				s.Handler().ServeHTTP(w, r)
				if w.Code != tc.status {
					t.Fatalf("status = %d, want %d: %s", w.Code, tc.status, w.Body)
				}
				wantCalls := 0
				if tc.status == http.StatusOK {
					wantCalls = route.calls
				}
				if probe.calls != wantCalls {
					t.Fatalf("operation invocations = %d, want %d", probe.calls, wantCalls)
				}
				// A rejected request must stop at the guard: an unread body proves
				// the handler never decoded or acted on it.
				if tc.status != http.StatusOK && body.reads != 0 {
					t.Fatalf("rejected request read the body %d times", body.reads)
				}
				if tc.status == http.StatusOK && body.reads == 0 {
					t.Fatalf("accepted request never read the body")
				}
			})
		}
	}
}
