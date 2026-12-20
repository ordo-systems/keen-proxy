package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/demo"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
)

// dnsAccessProbe counts the requests that would be allowed to issue a DNS probe.
type dnsAccessProbe struct {
	*fakeDaemon
	calls int
}

func (d *dnsAccessProbe) CheckDNS(context.Context, *model.Config) (daemon.DNSCheck, error) {
	d.calls++
	return daemon.DNSCheck{Route: "checked"}, nil
}

func TestDNSDestinationAuthorization(t *testing.T) {
	const resolver = "approved.invalid"
	const privateDoH = "https://" + resolver + "/dns-query"
	const udpFallback = "[2001:db8::53]:5353"
	legacy := func(c *model.Config) { c.DNS.Route = "" }
	profiles := func(c *model.Config) {
		c.Connections = []model.Connection{{ID: "edge", Type: model.ConnSingBox,
			Outbound: map[string]any{"type": "socks", "server": "203.0.113.4", "server_port": 1080}}}
	}
	tunnel := func(c *model.Config) {
		c.DNS.Route, c.DNS.Connection, c.DNS.Failure = "connection", "edge", "strict"
	}
	appliedTunnel := func(c *model.Config) { profiles(c); tunnel(c) }
	directFailure := func(c *model.Config) {
		appliedTunnel(c)
		c.DNS.Failure = "direct"
	}
	withUDPFallback := func(c *model.Config) {
		directFailure(c)
		c.DNS.UDPFallback = udpFallback
	}
	appliedFallback := func(c *model.Config) {
		appliedTunnel(c)
		c.Connections[0].Fallback = "backup"
		c.Connections = append(c.Connections, model.Connection{
			ID: "backup", Type: model.ConnSingBox,
			Outbound: map[string]any{"type": "socks", "server": "203.0.113.5", "server_port": 1080},
		})
	}
	forwardTo := func(c *model.Config, raw string) {
		c.DNS.Upstreams = []string{raw}
		c.DNS.ClientIPUpstream = raw
	}
	forwardPrivate := func(c *model.Config) { forwardTo(c, privateDoH) }
	forwardPublic := func(c *model.Config) {
		forwardPrivate(c)
		c.DNS.Bootstrap[resolver] = "9.9.9.9"
	}
	for _, tc := range []struct {
		name           string
		setup, edit    func(*model.Config)
		needsToken     bool
		applyOnlyToken bool
		needsApply     bool
	}{
		{name: "unchanged private target with interception edits", edit: func(c *model.Config) {
			c.DNS.FirefoxCanary = true
			c.DNS.Bootstrap["unused.invalid"] = "10.20.0.44"
			c.DNS.Upstreams[0] = "https://" + resolver + ":443/dns-query"
		}},
		{name: "enable client IP for an approved private resolver", applyOnlyToken: true, edit: forwardPrivate},
		{name: "retain client IP on the same effective private target", setup: forwardPrivate, edit: func(c *model.Config) {
			forwardTo(c, "https://"+resolver+":443")
			c.DNS.Bootstrap["unused.example"] = "10.20.0.44"
		}},
		{name: "disable client IP for an approved private resolver", setup: forwardPrivate, edit: func(c *model.Config) {
			c.DNS.ClientIPUpstream = ""
		}},
		{name: "change client IP recipient bootstrap", setup: forwardPublic, applyOnlyToken: true, edit: func(c *model.Config) {
			c.DNS.Bootstrap[resolver] = "1.1.1.1"
		}},
		{name: "change client IP recipient host with the same bootstrap", setup: forwardPublic, applyOnlyToken: true, edit: func(c *model.Config) {
			forwardTo(c, "https://other.example/dns-query")
			c.DNS.Bootstrap["other.example"] = c.DNS.Bootstrap[resolver]
		}},
		{name: "change client IP recipient port", setup: forwardPublic, applyOnlyToken: true, edit: func(c *model.Config) {
			forwardTo(c, "https://"+resolver+":8443/dns-query")
		}},
		{name: "change client IP recipient path", setup: forwardPublic, applyOnlyToken: true, edit: func(c *model.Config) {
			forwardTo(c, "https://"+resolver+"/other")
		}},
		{name: "new public literal with existing private target", edit: func(c *model.Config) {
			c.DNS.Upstreams = []string{"9.9.9.9", privateDoH}
		}},
		{name: "new effectively pinned public target", edit: func(c *model.Config) {
			c.DNS.Upstreams = []string{"tls://other.invalid"}
			c.DNS.Bootstrap["other.invalid"] = "2606:4700:4700::1111"
		}},
		{name: "new public literal with unchanged system fallback", setup: legacy, edit: func(c *model.Config) {
			c.DNS.Upstreams = []string{"9.9.9.9"}
		}},
		{name: "numeric host pinned to private address", needsToken: true, edit: func(c *model.Config) {
			c.DNS.Upstreams = []string{"https://9.9.9.9/dns-query"}
			c.DNS.Bootstrap["9.9.9.9"] = "10.20.0.53"
		}},
		{name: "new private literal", needsToken: true, edit: func(c *model.Config) {
			c.DNS.Upstreams = []string{"10.20.0.54"}
		}},
		{name: "unpinned hostname", setup: legacy, needsToken: true, edit: func(c *model.Config) {
			c.DNS.Upstreams = []string{"https://new.invalid/dns-query"}
		}},
		{name: "changed private bootstrap", needsToken: true, edit: func(c *model.Config) {
			c.DNS.Bootstrap[resolver] = "10.20.0.54"
		}},
		{name: "changed DoH path", needsToken: true, edit: func(c *model.Config) {
			c.DNS.Upstreams[0] = "https://" + resolver + "/other"
		}},
		{name: "changed DoH port", needsToken: true, edit: func(c *model.Config) {
			c.DNS.Upstreams[0] = "https://" + resolver + ":8443/dns-query"
		}},
		{name: "changed TLS name with same private pin", needsToken: true, edit: func(c *model.Config) {
			c.DNS.Upstreams[0] = "https://other.invalid/dns-query"
			c.DNS.Bootstrap["other.invalid"] = c.DNS.Bootstrap[resolver]
		}},
		{name: "changed unused fallback", edit: func(c *model.Config) { c.DNS.Fallback = "10.20.0.54:53" }},
		{name: "changed legacy fallback even if public", setup: legacy, needsToken: true, edit: func(c *model.Config) {
			c.DNS.Fallback = "9.9.9.9:53"
		}},
		{name: "legacy fallback reactivated", needsToken: true, edit: legacy},
		{name: "changed effective legacy fallback via bootstrap", setup: legacy, needsToken: true, edit: func(c *model.Config) {
			c.DNS.Bootstrap["127.0.0.1"] = "10.20.0.54"
		}},
		{name: "new route through an applied connection", setup: profiles, edit: tunnel, needsToken: true},
		{name: "unchanged tunnel with profile label edit", setup: appliedTunnel, edit: func(c *model.Config) {
			c.Connections[0].Name = "New label"
		}},
		{name: "tunnel with new public resolver", setup: appliedTunnel, needsToken: true, edit: func(c *model.Config) {
			c.DNS.Upstreams = []string{"https://9.9.9.9"}
		}},
		{name: "changed tunnel failure policy", setup: appliedTunnel, needsToken: true, edit: func(c *model.Config) {
			c.DNS.Failure = "direct"
		}},
		{name: "enable UDP fallback even if public", setup: directFailure, needsToken: true, edit: func(c *model.Config) {
			c.DNS.UDPFallback = "9.9.9.9:53"
		}},
		{name: "change UDP fallback address", setup: withUDPFallback, needsToken: true, edit: func(c *model.Config) {
			c.DNS.UDPFallback = "[2001:db8::54]:5353"
			c.DNS.Bootstrap["2001:db8::54"] = "2001:db8::53"
		}},
		{name: "change UDP fallback port", setup: withUDPFallback, needsToken: true, edit: func(c *model.Config) {
			c.DNS.UDPFallback = "[2001:db8::53]:53"
		}},
		{name: "retain equivalent UDP fallback address", setup: withUDPFallback, edit: func(c *model.Config) {
			c.DNS.UDPFallback = "[2001:0db8:0:0:0:0:0:53]:5353"
		}},
		{name: "retain same UDP fallback without applying bootstrap", setup: withUDPFallback, edit: func(c *model.Config) {
			c.DNS.Bootstrap["2001:db8::53"] = "10.20.0.54"
		}},
		{name: "disable UDP fallback", setup: withUDPFallback, edit: func(c *model.Config) {
			c.DNS.UDPFallback = ""
		}},
		{name: "change unrelated profile while checking tunnel", setup: appliedTunnel, edit: func(c *model.Config) {
			c.Connections = append(c.Connections, model.Connection{
				ID: "unrelated", Type: model.ConnSingBox,
				Outbound: map[string]any{"type": "socks", "server": "203.0.113.5", "server_port": 1080},
			})
		}},
		{name: "unapplied tunnel fallback profile change", setup: appliedFallback, needsToken: true, needsApply: true, edit: func(c *model.Config) {
			c.Connections[1].Outbound["server_port"] = 1081
		}},
		{name: "unapplied tunnel profile change", setup: appliedTunnel, needsToken: true, needsApply: true, edit: func(c *model.Config) {
			c.Connections[0].Outbound["server_port"] = 1081
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, credential := range []struct{ name, token string }{{"exempt", ""}, {"invalid", "wrong"}, {"bearer", "secret"}} {
				t.Run(credential.name, func(t *testing.T) {
					s, d := newServer()
					d.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
					d.cfg.DNS.Route = "direct"
					d.cfg.DNS.Upstreams = []string{privateDoH}
					d.cfg.DNS.Bootstrap = map[string]string{resolver: "10.20.0.53"}
					if tc.setup != nil {
						tc.setup(d.cfg)
					}
					draft := d.cfg.Clone()
					tc.edit(draft)
					body, err := json.Marshal(draft)
					if err != nil {
						t.Fatal(err)
					}
					probe := &dnsAccessProbe{fakeDaemon: d}
					s.D = probe
					h := s.Handler()
					wantProbe, wantApply := http.StatusOK, http.StatusOK
					if tc.needsToken && credential.token != s.Token {
						wantProbe, wantApply = http.StatusForbidden, http.StatusForbidden
					} else if tc.needsApply {
						wantProbe = http.StatusBadRequest
					}
					if tc.applyOnlyToken && credential.token != s.Token {
						wantApply = http.StatusForbidden
					}
					w := do(t, h, http.MethodPost, "/api/dns/check", string(body), credential.token, lan)
					assertDNSAccessStatus(t, w, wantProbe)
					wantCalls := 0
					if wantProbe == http.StatusOK {
						wantCalls = 1
					}
					if probe.calls != wantCalls || d.applied != nil || w.Header().Get("Set-Cookie") != "" {
						t.Fatalf("DNS check side effects: probes=%d, applied=%t, cookie=%t", probe.calls, d.applied != nil, w.Header().Get("Set-Cookie") != "")
					}
					if wantProbe == http.StatusBadRequest && !strings.Contains(w.Body.String(), "Apply connection changes first") {
						t.Fatalf("DNS check should report the pending profile change: %s", w.Body)
					}
					w = do(t, h, http.MethodPut, "/api/config", string(body), credential.token, lan)
					assertDNSAccessStatus(t, w, wantApply)
					if (d.applied != nil) != (wantApply == http.StatusOK) {
						t.Fatalf("configuration committed: %t", d.applied != nil)
					}
				})
			}
		})
	}
}

// Import previews a draft; it must not grant permission to use a new endpoint.
func TestDemoDNSUDPFallbackRoundTrip(t *testing.T) {
	const endpoint = "10.20.0.54:5353"
	const backup = `
api:
  no_token_from: [192.168.7.0/24]
connections:
  - {id: edge, type: link, link: "socks5://203.0.113.4:1080"}
dns:
  route: connection
  connection: edge
  failure: direct
  upstreams: ["https://192.0.2.53/dns-query"]
  udp_fallback: "` + endpoint + `"
`
	s, d := newServer()
	d.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
	d.cfg.Connections = []model.Connection{{ID: "edge", Type: model.ConnLink, Link: "socks5://203.0.113.4:1080"}}
	d.cfg.DNS.Route, d.cfg.DNS.Connection, d.cfg.DNS.Failure = "connection", "edge", "direct"
	d.cfg.DNS.Upstreams = []string{"https://192.0.2.53/dns-query"}
	s.D = demo.New(d.cfg)
	h := s.Handler()

	assertEndpoint := func(w *httptest.ResponseRecorder, want string) {
		t.Helper()
		if w.Code != http.StatusOK {
			t.Fatalf("configuration response: %d %s", w.Code, w.Body)
		}
		var wire struct {
			DNS map[string]json.RawMessage `json:"dns"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &wire); err != nil || len(wire.DNS) == 0 {
			t.Fatalf("missing DNS config: %s (%v)", w.Body, err)
		}
		raw, present := wire.DNS["udp_fallback"]
		if want == "" && present || want != "" && string(raw) != `"`+want+`"` {
			t.Fatalf("udp_fallback = %s (present=%t), want %q (empty is omitted)", raw, present, want)
		}
	}
	get := func(path string) *httptest.ResponseRecorder {
		return do(t, h, http.MethodGet, path, "", "", lan)
	}
	preview := func(text string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := yamlImportRequest(strings.NewReader(text), "")
		r.Host = routerHost
		r.Header.Del("Authorization")
		h.ServeHTTP(w, r)
		return w
	}

	assertEndpoint(get("/api/config"), "")
	draft := preview(backup)
	assertEndpoint(draft, endpoint)
	for _, invalid := range []string{
		strings.Replace(backup, "failure: direct", "failure: strict", 1),
		strings.Replace(backup, endpoint, "resolver.example:53", 1),
	} {
		w := preview(invalid)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "dns.udp_fallback") {
			t.Fatalf("invalid UDP fallback import: %d %s", w.Code, w.Body)
		}
	}
	for _, request := range [][2]string{{http.MethodPost, "/api/dns/check"}, {http.MethodPut, "/api/config"}} {
		w := do(t, h, request[0], request[1], draft.Body.String(), "", lan)
		assertDNSAccessStatus(t, w, http.StatusForbidden)
	}
	assertEndpoint(get("/api/config"), "")

	applied := do(t, h, http.MethodPut, "/api/config", draft.Body.String(), s.Token, lan)
	assertEndpoint(applied, endpoint)
	assertEndpoint(get("/api/config"), endpoint)
	full := get("/api/config/yaml")
	if full.Code != http.StatusOK {
		t.Fatalf("full backup: %d %s", full.Code, full.Body)
	}
	assertEndpoint(preview(full.Body.String()), endpoint)
	redacted := get("/api/config/yaml?redacted=1")
	if redacted.Code != http.StatusOK || strings.Contains(redacted.Body.String(), "udp_fallback") || strings.Contains(redacted.Body.String(), endpoint) {
		t.Fatalf("support backup exposed UDP fallback: %d %s", redacted.Code, redacted.Body)
	}
	assertEndpoint(get("/api/config"), endpoint)

	off := preview(strings.Replace(backup, `udp_fallback: "`+endpoint+`"`, "", 1))
	assertEndpoint(off, "")
	assertEndpoint(do(t, h, http.MethodPut, "/api/config", off.Body.String(), "", lan), "")
	assertEndpoint(get("/api/config"), "")
}

func assertDNSAccessStatus(t *testing.T, w *httptest.ResponseRecorder, want int) {
	t.Helper()
	if w.Code != want {
		t.Fatalf("status %d, want %d: %s", w.Code, want, w.Body)
	}
	if want == http.StatusForbidden {
		var reply struct{ Code string }
		if json.Unmarshal(w.Body.Bytes(), &reply) != nil || reply.Code != "panel_token_required" {
			t.Fatalf("missing token requirement code: %s", w.Body)
		}
	}
}

func TestDNSAccessAcceptsPanelSession(t *testing.T) {
	s, d := newServer()
	probe := &dnsAccessProbe{fakeDaemon: d}
	s.D = probe
	h := s.Handler()
	login := do(t, h, http.MethodPost, "/api/login", `{"token":"secret"}`, "", lan)
	if login.Code != http.StatusOK {
		t.Fatalf("login: %d %s", login.Code, login.Body)
	}
	cookies := login.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatal("login did not issue a session cookie")
	}
	r := httptest.NewRequest(http.MethodPost, "/api/dns/check", strings.NewReader(`{"dns":{"route":"direct","upstreams":["10.20.0.53"]}}`))
	r.Host, r.RemoteAddr = routerHost, lan
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", routerOrigin)
	r.AddCookie(cookies[0])
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	assertDNSAccessStatus(t, w, http.StatusOK)
	if probe.calls != 1 || d.applied != nil {
		t.Fatal("authenticated request did not perform only the draft probe")
	}

	const apply = `{"dns":{"route":"direct","upstreams":["https://127.0.0.1"],"client_ip_upstream":"https://127.0.0.1"}}`
	r = httptest.NewRequest(http.MethodPut, "/api/config", strings.NewReader(apply))
	r.Host, r.RemoteAddr = routerHost, lan
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", routerOrigin)
	r.AddCookie(cookies[0])
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	assertDNSAccessStatus(t, w, http.StatusOK)
	if d.applied == nil || d.applied.DNS.ClientIPUpstream != "https://127.0.0.1" {
		t.Fatal("authenticated session did not apply client IP forwarding")
	}
}
