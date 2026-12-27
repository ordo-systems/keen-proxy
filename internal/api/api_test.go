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
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/demo"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/domain/stats"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
	ndmsDNS          *daemon.NDMSDNSStatus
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

func (f *fakeDaemon) NDMSLocalDNS(context.Context) daemon.NDMSDNSStatus {
	if f.ndmsDNS != nil {
		return *f.ndmsDNS
	}
	return daemon.NDMSDNSStatus{State: "ready", Records: []model.DNSRecord{}}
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
	assert.Equal(t, http.StatusUnauthorized, do(t, h, "GET", "/api/status", "", "", lan).Code, "without token")
	assert.Equal(t, http.StatusUnauthorized, do(t, h, "GET", "/api/status", "", "wrong", lan).Code, "invalid token")
	assert.Equal(t, http.StatusOK, do(t, h, "GET", "/api/status", "", "secret", lan).Code, "with token")
	assert.Equal(t, http.StatusForbidden, do(t, h, "GET", "/api/status", "", "secret", "8.8.8.8:1234").Code, "from the internet")
}

func TestNoTokenFrom(t *testing.T) {
	s, d := newServer()
	d.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
	h := s.Handler()
	assert.Equal(t, http.StatusOK, do(t, h, "GET", "/api/status", "", "", lan).Code, "from trusted network without token")
	assert.Equal(t, http.StatusUnauthorized, do(t, h, "GET", "/api/status", "", "", "10.1.30.5:4000").Code, "from another network without token")
	// A forwarding header cannot turn an untrusted peer into a trusted address.
	r := httptest.NewRequest("GET", "/api/status", nil)
	r.RemoteAddr = "10.1.30.5:4000"
	r.Header.Set("X-Forwarded-For", "192.168.7.20")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	assert.Equal(t, http.StatusUnauthorized, rec.Code, "X-Forwarded-For")

	var sess map[string]any
	do(t, h, "GET", "/api/session?open=1", "", "", lan) // Reopening within an hour is not a new login.
	assert.NoError(t, json.Unmarshal(do(t, h, "GET", "/api/session?open=1", "", "", lan).Body.Bytes(), &sess))
	assert.Equal(t, true, sess["authed"], "session from trusted network: %v", sess)
	assert.Equal(t, true, sess["trusted"], "session from trusted network: %v", sess)
	assert.Equal(t, "192.168.7.0/24", sess["network"], "session from trusted network: %v", sess)
	assert.NoError(t, json.Unmarshal(do(t, h, "GET", "/api/session", "", "", "10.1.30.5:4000").Body.Bytes(), &sess))
	assert.Equal(t, false, sess["authed"], "session from untrusted network: %v", sess)
	assert.Equal(t, false, sess["trusted"], "session from untrusted network: %v", sess)
	p := d.journals[journal.Audit].Find(journal.Query{Text: "without token"}, nil)
	assert.Len(t, p.Entries, 1, "tokenless login in audit")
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
		assert.Equal(t, tc.want, doAt(t, h, tc.host, "GET", "/api/config", "", "", lan).Code, "Host %q without token", tc.host)
	}
	assert.Equal(t, http.StatusOK, doAt(t, h, "rebind.example:8086", "GET", "/api/config", "", "secret", lan).Code, "token under a public Host")
	var sess map[string]any
	assert.NoError(t, json.Unmarshal(doAt(t, h, "rebind.example:8086", "GET", "/api/session", "", "", lan).Body.Bytes(), &sess))
	assert.Equal(t, false, sess["authed"], "session under a public Host: %v", sess)
	assert.Equal(t, false, sess["trusted"], "session under a public Host: %v", sess)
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
			require.Equal(t, tc.want, w.Code, "PUT: %s", w.Body)
			var refusal struct{ Error, Code string }
			if tc.want == http.StatusForbidden {
				assert.NoError(t, json.Unmarshal(w.Body.Bytes(), &refusal), "refusal does not carry the token requirement code: %s", w.Body)
				assert.Equal(t, "panel_token_required", refusal.Code, "refusal does not carry the token requirement code: %s", w.Body)
				assert.Contains(t, refusal.Error, "panel token required", "refusal does not carry the token requirement code: %s", w.Body)
			}
			assert.Equal(t, tc.want == http.StatusOK, d.applied != nil, "committed")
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
	w := do(t, s.Handler(), http.MethodPut, "/api/config", body, "", lan)
	require.Equal(t, http.StatusForbidden, w.Code, "tokenless demo PUT changing panel access: %s", w.Body)
	require.Equal(t, "/opt/etc/keenproxy/token", d.Config().API.TokenFile, "demo token file changed")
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
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
	require.Equal(t, http.StatusOK, w.Code, "status: %s", w.Body)
	require.Equal(t, "redirect", got.Mode, "status: %s", w.Body)
	require.Equal(t, runtime.GOARCH, got.Build.Arch, "status: %s", w.Body)
	require.Contains(t, []string{"full", "lite"}, got.Build.Variant, "status did not include the running build: %s", w.Body)
}

func TestPutConfig(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	body := `{"groups":[{"name":"g","target":"direct","entries":["example.com"]}]}`
	w := do(t, h, "PUT", "/api/config", body, "secret", lan)
	require.Equal(t, http.StatusOK, w.Code, "PUT: %s", w.Body)
	require.NotNil(t, d.applied, "PUT: %s", w.Body)
	require.Equal(t, "example.com", d.applied.Groups[0].Entries[0], "PUT: %s", w.Body)
	bad := `{"groups":[{"name":"g","target":"nowhere","entries":["example.com"]}]}`
	w = do(t, h, "PUT", "/api/config", bad, "secret", lan)
	assert.Equal(t, http.StatusUnprocessableEntity, w.Code, "invalid configuration: %s", w.Body)
	assert.Contains(t, w.Body.String(), "nowhere", "invalid configuration")
	w = do(t, h, "PUT", "/api/config", `{"unknown":1}`, "secret", lan)
	assert.Equal(t, http.StatusBadRequest, w.Code, "unknown field")
	d.failErr = errors.New("sing-box rejected")
	w = do(t, h, "PUT", "/api/config", body, "secret", lan)
	assert.Equal(t, http.StatusUnprocessableEntity, w.Code, "apply error: %s", w.Body)
	assert.Contains(t, w.Body.String(), "sing-box", "apply error")
}

func TestPutConfigOpaqueRevision(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	body := `{"revision":"boot-4:2","groups":[{"name":"g","target":"direct","entries":["example.com"]}]}`
	w := do(t, h, http.MethodPut, "/api/config", body, "secret", lan)
	require.Equal(t, http.StatusOK, w.Code, "PUT did not forward the exact revision: %s", w.Body.String())
	require.NotNil(t, d.applied, "PUT did not forward the exact revision: %s", w.Body.String())
	require.Equal(t, "boot-4:2", d.applied.Revision, "PUT did not forward the exact revision: %s", w.Body.String())
	require.Equal(t, "no-store", w.Header().Get("Cache-Control"), "PUT response contains secrets and must not be stored")
	read := do(t, h, http.MethodGet, "/api/config", "", "secret", lan)
	require.Equal(t, http.StatusOK, read.Code, "config GET")
	require.Equal(t, "no-store", read.Header().Get("Cache-Control"), "config GET must not be stored")
	var version struct {
		Revision string `json:"revision"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &version), "PUT response did not carry the opaque revision: %s", w.Body.String())
	require.Equal(t, "boot-4:2", version.Revision, "PUT response did not carry the opaque revision: %s", w.Body.String())
	d.failErr = daemon.ErrStaleConfig
	w = do(t, h, http.MethodPut, "/api/config", body, "secret", lan)
	require.Equal(t, http.StatusConflict, w.Code, "stale PUT: %s", w.Body.String())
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
	require.Equal(t, http.StatusOK, w.Code, "live configuration with failed save: %s", w.Body)
	var cfg model.Config
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &cfg))
	require.Equal(t, "boot-4:3", cfg.Revision, "PUT did not return the canonical committed configuration: %s", w.Body)
	require.Len(t, cfg.Groups, 1, "PUT did not return the canonical committed configuration: %s", w.Body)
	require.Equal(t, []string{"canonical.example"}, cfg.Groups[0].Entries, "PUT did not return the canonical committed configuration: %s", w.Body)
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
					assert.Equal(t, wantCode, w.Code, "response: %s", w.Body)
					if route.method == http.MethodPost && tt.valid {
						var got map[string]any
						assert.NoError(t, json.Unmarshal(w.Body.Bytes(), &got), "validation acknowledgment: %s", w.Body)
						assert.Equal(t, map[string]any{"ok": true}, got, "validation acknowledgment")
					}
					assert.Equal(t, wantCalls, d.applyCalls, "Apply calls")
					if wantCalls == 0 {
						assert.Same(t, before, d.cfg, "current configuration changed")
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
	assert.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
	assert.Equal(t, 200, w.Code, "parse: %v", got)
	assert.Equal(t, "trojan", got["protocol"], "parse: %v", got)
	assert.Equal(t, "\u041c\u043e\u0439", got["name"], "parse: %v", got)
	assert.Equal(t, "tr.example.com", got["server"], "parse: %v", got)
	w = do(t, s.Handler(), "POST", "/api/links/parse", `{"link":"vless://u@h:1?type=xhttp"}`, "secret", lan)
	assert.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
	transport, _ := got["transport"].(map[string]any)
	assert.Equal(t, 200, w.Code, "xhttp preview: %v", got)
	assert.Equal(t, "link", got["type"], "xhttp preview: %v", got)
	assert.Equal(t, "vless", got["protocol"], "xhttp preview: %v", got)
	assert.Equal(t, "xhttp", transport["type"], "xhttp preview: %v", got)
	w = do(t, s.Handler(), "POST", "/api/links/parse", `{"link":"vless://u@h:1?type=nope"}`, "secret", lan)
	assert.Equal(t, http.StatusUnprocessableEntity, w.Code, "invalid transport: %s", w.Body)
	for _, tc := range []struct{ name, link, wantName string }{
		{"no fragment", ttPreviewLink(), "Finland"},
		{"escaped fragment", ttPreviewLink() + "#Escaped%20Name", "Escaped Name"},
		{"empty fragment", ttPreviewLink() + "#", "Finland"},
		{"malformed fragment", ttPreviewLink() + "#%zz", "Finland"},
	} {
		w = do(t, s.Handler(), "POST", "/api/links/parse", `{"link":"`+tc.link+`"}`, "secret", lan)
		var preview map[string]any
		assert.NoError(t, json.Unmarshal(w.Body.Bytes(), &preview))
		want := map[string]any{
			"type": "link", "name": tc.wantName, "protocol": "trusttunnel",
			"server": "203.0.113.50", "port": float64(443), "tls": true,
		}
		assert.Equal(t, http.StatusOK, w.Code, "tt preview %s: %v", tc.name, preview)
		assert.Equal(t, want, preview, "tt preview %s", tc.name)
	}
	wantRejected := map[string]any{"error": "client_random_prefix is not supported; a server with that rule drops the TLS handshake. Export a link without client_random rules"}
	bad := do(t, s.Handler(), "POST", "/api/links/parse", `{"link":"`+ttPreviewLink(ttField{0x0B, "aa"})+"#IgnoredName"+`"}`, "secret", lan)
	var rejected map[string]any
	assert.NoError(t, json.Unmarshal(bad.Body.Bytes(), &rejected), "invalid tt preview")
	assert.Equal(t, http.StatusUnprocessableEntity, bad.Code, "invalid tt preview: %v", rejected)
	assert.Equal(t, wantRejected, rejected, "invalid tt preview")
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
	require.Equal(t, http.StatusUnprocessableEntity, w.Code, "raw API: %s", w.Body)
	require.Contains(t, w.Body.String(), "conflicts", "raw API")
	require.Nil(t, d.applied, "mixed payload was applied")
	yaml := `{"yaml":"connections:\n  - {id: tt, type: link, link: 'tt://?one', trusttunnel: {link: 'tt://?two'}}\n"}`
	w = do(t, s.Handler(), "POST", "/api/config/import", yaml, "secret", lan)
	require.Equal(t, http.StatusBadRequest, w.Code, "yaml import: %s", w.Body)
	require.Contains(t, w.Body.String(), "conflicts", "yaml import")
}

func TestUIFallback(t *testing.T) {
	s, _ := newServer()
	h := s.Handler()
	for _, p := range []string{"/", "/connections", "/lists/whitelist"} {
		w := do(t, h, "GET", p, "", "", lan)
		assert.Equal(t, 200, w.Code, "%s: %q", p, w.Body.String())
		assert.Contains(t, w.Body.String(), "id=app", "%s", p)
	}
	w := do(t, h, "GET", "/assets/app.js", "", "", lan)
	assert.Equal(t, "js", w.Body.String(), "assets")
	assert.Contains(t, w.Header().Get("Cache-Control"), "immutable", "assets")
	assert.Equal(t, 404, do(t, h, "GET", "/api/nope", "", "secret", lan).Code, "unknown API")
}

func TestStatsEndpoints(t *testing.T) {
	s, _ := newServer()
	w := do(t, s.Handler(), "GET", "/api/stats?series=1", "", "secret", lan)
	assert.Equal(t, 200, w.Code, "stats: %s", w.Body)
	assert.Contains(t, w.Body.String(), "outbounds", "stats")
	w = do(t, s.Handler(), "GET", "/api/stats/hosts?tag=fi", "", "secret", lan)
	assert.Equal(t, 200, w.Code, "hosts: %s", w.Body)
	assert.Contains(t, w.Body.String(), "youtube.com", "hosts")
}

// The panel requests a short preview, then every retained host; invalid limits keep the old default.
func TestHostsLimit(t *testing.T) {
	s, d := newServer()
	for _, l := range []string{"10", strconv.Itoa(stats.MaxHosts), strconv.Itoa(stats.MaxHosts + 1), "0", "x"} {
		require.Equal(t, 200, do(t, s.Handler(), "GET", "/api/stats/hosts?tag=fi&limit="+l, "", "secret", lan).Code, "limit %s", l)
	}
	want := []int{10, stats.MaxHosts, 200, 200, 200}
	assert.Equal(t, want, d.limits)
}

func TestJournalEndpoints(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	do(t, h, "POST", "/api/login", `{"token":"nope"}`, "", lan)
	do(t, h, "POST", "/api/login", `{"token":"secret"}`, "", lan)
	d.journals[journal.System].Add(journal.Entry{Level: "WARN", Source: "keenproxy", Message: "token secret appeared in message"})

	w := do(t, h, "GET", "/api/journal/audit?result=error", "", "secret", lan)
	var page journal.Page
	assert.NoError(t, json.Unmarshal(w.Body.Bytes(), &page))
	assert.Equal(t, http.StatusOK, w.Code, "login audit: %s", w.Body)
	if assert.Len(t, page.Entries, 1, "login audit: %s", w.Body) {
		assert.Contains(t, page.Entries[0].Details, "192.168.7.88", "login audit: %s", w.Body)
	}
	assert.Contains(t, page.Facets["result"], "ok", "filter values: %v", page.Facets)
	assert.Equal(t, http.StatusNotFound, do(t, h, "GET", "/api/journal/nope", "", "secret", lan).Code, "unknown journal")
	w = do(t, h, "GET", "/api/journal/system/export?since=1h", "", "secret", lan)
	assert.Contains(t, w.Header().Get("Content-Disposition"), "keenproxy-system-", "export")
	assert.NotContains(t, w.Body.String(), "secret", "export")
	assert.Contains(t, w.Body.String(), "appeared in message", "export")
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
	require.Equal(t, http.StatusOK, w.Code, "journal export")
	require.NotContains(t, got, token, "journal export leaked panel token")
	require.NotContains(t, got, configured, "journal export leaked configured secret")
	require.Contains(t, got, "prefix ••• middle ••• suffix", "journal export redaction or surrounding text mismatch")
}

func TestJournalGenerationMatchesStream(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	w := do(t, h, "GET", "/api/journal/system", "", "secret", lan)
	var page journal.Page
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &page), "empty page generation: %d %s", w.Code, w.Body)
	require.NotEmpty(t, page.Generation, "empty page generation: %d %s", w.Code, w.Body)
	require.Empty(t, page.Entries, "empty page generation: %d %s", w.Code, w.Body)
	other := journal.New(journal.Options{}).Find(journal.Query{}, nil).Generation
	require.NotEqual(t, page.Generation, other, "different journals share a generation")
	server := httptest.NewServer(h)
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/api/journal/system/stream", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer secret")
	resp, err := server.Client().Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode, "stream status")
	messages := []string{"first stream record", "second stream record", "third stream record"}
	for _, message := range messages {
		d.journals[journal.System].Add(journal.Entry{Message: message})
	}
	scanner := bufio.NewScanner(resp.Body)
	require.True(t, scanner.Scan(), "expected initial SSE comment: %v", scanner.Err())
	require.Equal(t, ": ok", scanner.Text(), "expected initial SSE comment")
	require.True(t, scanner.Scan(), "expected initial SSE separator: %v", scanner.Err())
	require.Empty(t, scanner.Text(), "expected initial SSE separator")
	for _, message := range messages {
		require.True(t, scanner.Scan(), "expected event ID for %q: %v", message, scanner.Err())
		require.Equal(t, "id: "+page.Generation, scanner.Text(), "expected event ID for %q", message)
		require.True(t, scanner.Scan(), "expected event data for %q: %v", message, scanner.Err())
		data, ok := strings.CutPrefix(scanner.Text(), "data: ")
		require.True(t, ok, "invalid event for %q: %q", message, scanner.Text())
		var event struct {
			journal.Entry
			Generation string `json:"generation"`
		}
		require.NoError(t, json.Unmarshal([]byte(data), &event), "invalid event for %q: %q", message, data)
		require.Equal(t, page.Generation, event.Generation, "invalid event for %q: %q", message, data)
		require.Equal(t, message, event.Message, "invalid event for %q: %q", message, data)
		require.NotZero(t, event.ID, "invalid event for %q: %q", message, data)
		require.True(t, scanner.Scan(), "missing event separator after %q: %v", message, scanner.Err())
		require.Empty(t, scanner.Text(), "missing event separator after %q", message)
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
		require.Equal(t, http.StatusOK, w.Code, "journal: %s", w.Body)
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &p), "journal: %s", w.Body)
		return p
	}
	p := page("?hide_quic_cancel=1&level=ERROR&limit=2")
	require.Len(t, p.Entries, 2, "first filtered page: %+v", p)
	require.True(t, p.HasMore, "first filtered page: %+v", p)
	require.Equal(t, entries[3].Message, p.Entries[0].Message, "first filtered page: %+v", p)
	require.Equal(t, "keenproxy", p.Entries[1].Source, "first filtered page: %+v", p)
	p = page("?hide_quic_cancel=1&level=ERROR&limit=2&before=" + strconv.FormatUint(p.Entries[1].ID, 10))
	require.Len(t, p.Entries, 2, "second filtered page: %+v", p)
	require.False(t, p.HasMore, "second filtered page: %+v", p)
	require.Equal(t, entries[1].Message, p.Entries[0].Message, "second filtered page: %+v", p)
	require.Equal(t, entries[0].Message, p.Entries[1].Message, "second filtered page: %+v", p)
	p = page("")
	require.Len(t, p.Entries, len(entries), "unfiltered page: %+v", p)
	require.Equal(t, cancel, p.Entries[1].Message, "unfiltered page: %+v", p)
	require.Equal(t, "ERROR", p.Entries[1].Level, "unfiltered page: %+v", p)
	w := do(t, h, "GET", "/api/journal/system/export?since=1h&hide_quic_cancel=1", "", "secret", lan)
	require.Equal(t, http.StatusOK, w.Code, "export did not retain the original error: %s", w.Body)
	require.Contains(t, w.Body.String(), "ERROR  sing-box  "+cancel+"\n", "export did not retain the original error")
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
				require.Equal(t, tc.status, w.Code, "response: %s", w.Body)
				wantCalls := 0
				if tc.status == http.StatusOK {
					wantCalls = route.calls
				}
				require.Equal(t, wantCalls, probe.calls, "operation invocations")
				// A rejected request must stop at the guard: an unread body proves
				// the handler never decoded or acted on it.
				if tc.status != http.StatusOK {
					require.Zero(t, body.reads, "rejected request read the body %d times", body.reads)
				} else {
					require.NotZero(t, body.reads, "accepted request never read the body")
				}
			})
		}
	}
}

func TestLocalBuildIdentity(t *testing.T) {
	for _, modified := range []string{"true", "false"} {
		t.Run(modified, func(t *testing.T) {
			got := readRunningBuild(&debug.BuildInfo{Settings: []debug.BuildSetting{
				{Key: "vcs.revision", Value: "123456789abcdef"},
				{Key: "vcs.modified", Value: modified},
			}})
			require.Equal(t, "1234567", got.Revision, "unexpected local build metadata: %+v", got)
			require.Equal(t, modified == "true", got.Dirty, "unexpected local build metadata: %+v", got)
		})
	}
	got := readRunningBuild(nil)
	require.Empty(t, got.Revision, "expected no source metadata without VCS info: %+v", got)
	require.False(t, got.Dirty, "expected no source metadata without VCS info: %+v", got)
}

func TestFirewallStatusIsAuthenticatedAndReadOnly(t *testing.T) {
	d := daemon.New(daemon.Options{Firewall: netfilter.NewFirewall(), RuleSetDir: t.TempDir()})
	h := (&Server{D: d, Token: "test-token"}).Handler()
	const path, peer = "/api/firewall/status", "127.0.0.1:1234"
	require.Equal(t, http.StatusUnauthorized, do(t, h, "GET", path, "", "", peer).Code, "anonymous status")
	gotMethod := do(t, h, "POST", path, "", "test-token", peer).Code
	require.Contains(t, []int{http.StatusMethodNotAllowed, http.StatusNotFound}, gotMethod, "status allowed mutation: %d", gotMethod)
	got := do(t, h, "GET", path, "", "test-token", peer)
	require.Equal(t, http.StatusOK, got.Code, "authenticated status: %s", got.Body)
	require.Equal(t, "no-store", got.Header().Get("Cache-Control"))
	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(got.Body.Bytes(), &fields))
	for field, want := range map[string]string{
		"state": `"unknown"`, "process_running": `false`, "table_present": `null`,
		"generation": `null`, "hooks": `{}`, "last_reconcile": `null`, "last_error": `null`,
	} {
		assert.Equal(t, want, string(fields[field]), "field %s", field)
	}
}
