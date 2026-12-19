package api

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestSubscriptionPreview(t *testing.T) {
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("subscription-userinfo", "upload=1; download=2; total=3")
		list := "vless://11111111-2222-3333-4444-555555555555@a.example:443?security=tls#A\ntrojan://pw@b.example:443#B\n"
		w.Write([]byte(base64.StdEncoding.EncodeToString([]byte(list))))
	}))
	defer feed.Close()

	s, _ := newServer()
	h := s.Handler()
	body := `{"url":"` + feed.URL + `"}`
	w := do(t, h, "POST", "/api/subscriptions/preview", body, "secret", lan)
	if w.Code != http.StatusOK {
		t.Fatalf("preview: %d %s", w.Code, w.Body.String())
	}
	var out struct {
		Servers  []map[string]any `json:"servers"`
		Userinfo *struct {
			Total int64 `json:"total"`
		} `json:"userinfo"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Servers) != 2 {
		t.Fatalf("servers: %v", out.Servers)
	}
	if out.Servers[0]["protocol"] != "vless" || out.Servers[0]["server"] != "a.example" {
		t.Errorf("metadata: %v", out.Servers[0])
	}
	if out.Userinfo == nil || out.Userinfo.Total != 3 {
		t.Errorf("userinfo: %+v", out.Userinfo)
	}
}

func TestSubscriptionPreviewClashYAML(t *testing.T) {
	const feedBody = `proxies:
  - name: Loopback Shadowsocks
    type: ss
    server: 127.0.0.1
    port: 8388
    cipher: aes-128-gcm
    password: sample-preview-password
`
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = w.Write([]byte(feedBody))
	}))
	t.Cleanup(feed.Close)

	s, _ := newServer()
	w := do(t, s.Handler(), "POST", "/api/subscriptions/preview", `{"url":"`+feed.URL+`"}`, "secret", lan)
	if w.Code != http.StatusOK {
		t.Fatalf("preview: %d %s", w.Code, w.Body.String())
	}
	type server struct {
		Name     string `json:"name"`
		Type     string `json:"type"`
		Protocol string `json:"protocol"`
		Server   string `json:"server"`
		Port     int    `json:"port"`
	}
	var out struct {
		Servers []server `json:"servers"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	want := server{Name: "Loopback Shadowsocks", Type: model.ConnSingBox, Protocol: "shadowsocks", Server: "127.0.0.1", Port: 8388}
	if len(out.Servers) != 1 || out.Servers[0] != want {
		t.Fatalf("preview servers = %+v, want [%+v]", out.Servers, want)
	}
	if strings.Contains(w.Body.String(), "sample-preview-password") {
		t.Fatal("preview exposed the provider password")
	}
}

func TestSubscriptionPreviewLocalDestinationPolicy(t *testing.T) {
	var calls atomic.Int32
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte("trojan://pw@b.example:443#B"))
	}))
	defer feed.Close()

	s, d := newServer()
	d.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
	h := s.Handler()
	const path = "/api/subscriptions/preview"
	body := `{"url":"` + feed.URL + `"}`
	for _, token := range []string{"", "wrong"} {
		w := do(t, h, "POST", path, body, token, lan)
		if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "subscription destination is not allowed") {
			t.Fatalf("trusted LAN without a valid token: %d %s", w.Code, w.Body.String())
		}
	}
	if got := calls.Load(); got != 0 {
		t.Fatalf("local feed received %d calls without token authentication", got)
	}

	r := httptest.NewRequest("POST", path, strings.NewReader(body))
	r.Host, r.RemoteAddr = routerHost, lan
	r.Header.Set("Content-Type", "application/json")
	r.AddCookie(loginPanelSession(t, h, routerOrigin))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK || calls.Load() != 1 {
		t.Fatalf("trusted LAN with a valid session cookie: %d %s", w.Code, w.Body.String())
	}
}

func TestSubscriptionPreviewInstallationID(t *testing.T) {
	received := make(chan string, 1)
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received <- r.Header.Get("X-Hwid")
		_, _ = w.Write([]byte("trojan://pw@b.example:443#B"))
	}))
	defer feed.Close()

	s, fake := newServer()
	fake.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.yaml")
	fake.feedDaemon = daemon.New(daemon.Options{ConfigPath: path})
	h := s.Handler()
	const endpoint = "/api/subscriptions/preview"
	const optIn = `,"send_hwid":true`
	body := func(option string) string { return `{"url":"` + feed.URL + `"` + option + `}` }
	w := do(t, h, "POST", endpoint, body(optIn), "", lan)
	if w.Code != http.StatusForbidden {
		t.Fatalf("tokenless HWID preview: %d %s", w.Code, w.Body.String())
	}
	if _, err := os.Stat(path + ".installation-secret"); !os.IsNotExist(err) {
		t.Fatalf("tokenless preview accessed the identity store: %v", err)
	}
	select {
	case <-received:
		t.Fatal("tokenless HWID preview contacted the feed")
	default:
	}

	preview := func(option string) string {
		t.Helper()
		w := do(t, h, "POST", endpoint, body(option), "secret", lan)
		if w.Code != http.StatusOK {
			t.Fatalf("preview: %d %s", w.Code, w.Body.String())
		}
		id := <-received
		if id != "" && strings.Contains(w.Body.String(), id) {
			t.Fatal("preview exposed the installation ID")
		}
		return id
	}
	if preview("") != "" {
		t.Fatal("preview sent the installation ID by default")
	}
	if preview(optIn) == "" {
		t.Fatal("opted-in preview did not send the installation ID")
	}
	if preview(`,"send_hwid":false`) != "" {
		t.Fatal("opted-out preview sent the installation ID")
	}
}

func TestSubscriptionPreviewHysteria2WithHoppingPorts(t *testing.T) {
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[{"type":"hysteria2","server":"vpn.example.test","server_ports":["20000:20003"],"password":"example","tls":{"enabled":true}}]`))
	}))
	defer feed.Close()
	s, _ := newServer()
	w := do(t, s.Handler(), "POST", "/api/subscriptions/preview", `{"url":"`+feed.URL+`"}`, "secret", lan)
	want := http.StatusOK
	if !testHasHysteria2 {
		want = http.StatusUnprocessableEntity
	}
	if w.Code != want {
		t.Fatalf("want %d, got %d: %s", want, w.Code, w.Body.String())
	}
}

func TestSubscriptionPreviewUserAgent(t *testing.T) {
	type received struct{ userAgent, hwid string }
	requests := make(chan received, 8)
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- received{r.Header.Get("User-Agent"), r.Header.Get("X-Hwid")}
		_, _ = w.Write([]byte("trojan://pw@b.example:443#B"))
	}))
	defer feed.Close()

	s, d := newServer()
	d.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
	h := s.Handler()
	preview := func(t *testing.T, token, body string) *httptest.ResponseRecorder {
		t.Helper()
		return do(t, h, http.MethodPost, "/api/subscriptions/preview", body, token, lan)
	}
	expectHeader := func(t *testing.T, w *httptest.ResponseRecorder, want string) {
		t.Helper()
		if w.Code != http.StatusOK {
			t.Fatalf("preview: %d %s", w.Code, w.Body)
		}
		select {
		case got := <-requests:
			if got.userAgent != want {
				t.Fatalf("preview User-Agent = %q, want %q", got.userAgent, want)
			}
			if got.hwid != "" {
				t.Fatalf("preview sent installation ID without opt-in: %q", got.hwid)
			}
			if strings.Contains(w.Body.String(), got.userAgent) {
				t.Fatal("preview response exposed the User-Agent")
			}
		default:
			t.Fatal("preview did not contact the feed")
		}
	}

	expectHeader(t, preview(t, "secret", `{"url":"`+feed.URL+`"}`), "KeenProxy")
	expectHeader(t, preview(t, "secret", `{"url":"`+feed.URL+`","user_agent":"  ProviderClient/1.2  "}`), "ProviderClient/1.2")
	expectHeader(t, preview(t, "secret", `{"url":"`+feed.URL+`","user_agent":""}`), "KeenProxy")
	expectHeader(t, preview(t, "secret", `{"url":"`+feed.URL+`","user_agent":"   "}`), "KeenProxy")
	limitUserAgent := strings.Repeat("A", 512)
	expectHeader(t, preview(t, "secret", `{"url":"`+feed.URL+`","user_agent":"  `+limitUserAgent+`  "}`), limitUserAgent)

	t.Run("over limit", func(t *testing.T) {
		overlong := "  " + strings.Repeat("B", 513) + "  "
		body, err := json.Marshal(map[string]any{"url": feed.URL, "user_agent": overlong})
		if err != nil {
			t.Fatal(err)
		}
		w := preview(t, "secret", string(body))
		if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "user_agent") ||
			!strings.Contains(w.Body.String(), "512") || strings.Contains(w.Body.String(), "BBBBBB") {
			t.Fatalf("overlong User-Agent preview = %d %s", w.Code, w.Body)
		}
		select {
		case got := <-requests:
			t.Fatalf("overlong User-Agent contacted the feed: %+v", got)
		default:
		}
	})

	for i, userAgent := range []string{
		"Provider\tClient", "Provider\r\nX-Injected: yes", "Provider\nClient", "Provider\rClient",
		"\x00", "Provider\x7fClient",
	} {
		t.Run("invalid "+strconv.Itoa(i), func(t *testing.T) {
			body, err := json.Marshal(map[string]any{"url": feed.URL, "user_agent": userAgent})
			if err != nil {
				t.Fatal(err)
			}
			w := preview(t, "secret", string(body))
			if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "user_agent") {
				t.Fatalf("invalid User-Agent preview = %d %s", w.Code, w.Body)
			}
			select {
			case got := <-requests:
				t.Fatalf("invalid User-Agent contacted the feed: %+v", got)
			default:
			}
		})
	}

	w := preview(t, "", `{"url":"`+feed.URL+`","send_hwid":true,"user_agent":"ProviderClient/1.2"}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("tokenless HWID preview with custom User-Agent: %d %s", w.Code, w.Body)
	}
	select {
	case got := <-requests:
		t.Fatalf("tokenless HWID preview contacted the feed: %+v", got)
	default:
	}

	t.Run("authenticated HWID with custom User-Agent", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		d.feedDaemon = daemon.New(daemon.Options{ConfigPath: filepath.Join(dir, "config.yaml")})
		body, err := json.Marshal(map[string]any{
			"url": feed.URL, "send_hwid": true, "user_agent": "  ProviderClient/1.2  ",
		})
		if err != nil {
			t.Fatal(err)
		}
		w := preview(t, "secret", string(body))
		if w.Code != http.StatusOK {
			t.Fatalf("authenticated HWID preview: %d %s", w.Code, w.Body)
		}
		select {
		case got := <-requests:
			if got.userAgent != "ProviderClient/1.2" || got.hwid == "" {
				t.Fatalf("authenticated preview headers = User-Agent %q, X-Hwid %q; want custom User-Agent and nonempty HWID",
					got.userAgent, got.hwid)
			}
			if strings.Contains(w.Body.String(), got.hwid) || strings.Contains(w.Body.String(), got.userAgent) {
				t.Fatal("preview response exposed the installation ID or User-Agent")
			}
		default:
			t.Fatal("authenticated HWID preview did not contact the feed")
		}
	})
}

func TestSubscriptionUserAgentConfigContract(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	importYAML := func(t *testing.T, document string) *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(map[string]string{"yaml": document})
		if err != nil {
			t.Fatal(err)
		}
		return do(t, h, http.MethodPost, "/api/config/import", string(body), "secret", lan)
	}

	const validYAML = "schema_version: 1\nsubscriptions:\n  - id: feed\n    name: Feed\n    url: 'https://provider.example/sub'\n    mode: auto\n    auto_update: false\n    user_agent: '  ProviderClient/1.2  '\n"
	preview := importYAML(t, validYAML)
	if preview.Code != http.StatusOK || d.applyCalls != 0 {
		t.Fatalf("YAML preview: %d %s, apply calls=%d", preview.Code, preview.Body, d.applyCalls)
	}
	var draft model.Config
	if err := json.Unmarshal(preview.Body.Bytes(), &draft); err != nil || len(draft.Subscriptions) != 1 ||
		draft.Subscriptions[0].UserAgent != "ProviderClient/1.2" {
		t.Fatalf("YAML preview did not trim user_agent: %s (%v)", preview.Body, err)
	}
	applied := do(t, h, http.MethodPut, "/api/config", preview.Body.String(), "secret", lan)
	if applied.Code != http.StatusOK || !strings.Contains(applied.Body.String(), `"user_agent":"ProviderClient/1.2"`) {
		t.Fatalf("Apply user_agent: %d %s", applied.Code, applied.Body)
	}
	if got := d.cfg.Subscriptions[0].UserAgent; got != "ProviderClient/1.2" {
		t.Fatalf("applied User-Agent = %q", got)
	}

	clearBody, err := json.Marshal(map[string]any{"subscriptions": []map[string]any{{
		"id": "feed", "name": "Feed", "url": "https://provider.example/sub",
		"mode": "auto", "auto_update": false, "user_agent": "   ",
	}}})
	if err != nil {
		t.Fatal(err)
	}
	cleared := do(t, h, http.MethodPut, "/api/config", string(clearBody), "secret", lan)
	if cleared.Code != http.StatusOK || strings.Contains(cleared.Body.String(), "user_agent") ||
		d.cfg.Subscriptions[0].UserAgent != "" {
		t.Fatalf("clear user_agent: %d %s (applied %q)", cleared.Code, cleared.Body, d.cfg.Subscriptions[0].UserAgent)
	}

	badBody, err := json.Marshal(map[string]any{"subscriptions": []map[string]any{{
		"id": "feed", "name": "Feed", "url": "https://provider.example/sub",
		"mode": "auto", "auto_update": false, "user_agent": "ProviderClient\r\nX-Injected: yes",
	}}})
	if err != nil {
		t.Fatal(err)
	}
	rejected := do(t, h, http.MethodPut, "/api/config", string(badBody), "secret", lan)
	if rejected.Code != http.StatusUnprocessableEntity || !strings.Contains(rejected.Body.String(), "user_agent") ||
		d.cfg.Subscriptions[0].UserAgent != "" {
		t.Fatalf("invalid user_agent Apply: %d %s", rejected.Code, rejected.Body)
	}
	badYAML := importYAML(t, "schema_version: 1\nsubscriptions:\n  - id: feed\n    name: Feed\n    url: 'https://provider.example/sub'\n    mode: auto\n    user_agent: \"ProviderClient\tX\"\n")
	if badYAML.Code != http.StatusBadRequest || !strings.Contains(badYAML.Body.String(), "user_agent") {
		t.Fatalf("invalid YAML user_agent import: %d %s", badYAML.Code, badYAML.Body)
	}

	limitUserAgent := strings.Repeat("A", 512)
	limitYAML := "schema_version: 1\nsubscriptions:\n  - id: feed\n    name: Feed\n    url: 'https://provider.example/sub'\n    mode: auto\n    user_agent: '  " + limitUserAgent + "  '\n"
	limitPreview := importYAML(t, limitYAML)
	var limitDraft model.Config
	if limitPreview.Code != http.StatusOK || json.Unmarshal(limitPreview.Body.Bytes(), &limitDraft) != nil ||
		len(limitDraft.Subscriptions) != 1 || limitDraft.Subscriptions[0].UserAgent != limitUserAgent {
		t.Fatalf("512-byte YAML user_agent preview: %d %s", limitPreview.Code, limitPreview.Body)
	}
	overlongYAML := "schema_version: 1\nsubscriptions:\n  - id: feed\n    name: Feed\n    url: 'https://provider.example/sub'\n    mode: auto\n    user_agent: '  " + strings.Repeat("B", 513) + "  '\n"
	rejectedYAML := importYAML(t, overlongYAML)
	if rejectedYAML.Code != http.StatusBadRequest || !strings.Contains(rejectedYAML.Body.String(), "user_agent") ||
		!strings.Contains(rejectedYAML.Body.String(), "512") || strings.Contains(rejectedYAML.Body.String(), "BBBBBB") {
		t.Fatalf("overlong YAML user_agent import: %d %s", rejectedYAML.Code, rejectedYAML.Body)
	}

	limitBody, err := json.Marshal(map[string]any{"subscriptions": []map[string]any{{
		"id": "feed", "name": "Feed", "url": "https://provider.example/sub",
		"mode": "auto", "auto_update": false, "user_agent": "  " + limitUserAgent + "  ",
	}}})
	if err != nil {
		t.Fatal(err)
	}
	appliedLimit := do(t, h, http.MethodPut, "/api/config", string(limitBody), "secret", lan)
	if appliedLimit.Code != http.StatusOK || d.cfg.Subscriptions[0].UserAgent != limitUserAgent {
		t.Fatalf("512-byte user_agent Apply: %d %s (applied %q)", appliedLimit.Code, appliedLimit.Body, d.cfg.Subscriptions[0].UserAgent)
	}
	overlongBody, err := json.Marshal(map[string]any{"subscriptions": []map[string]any{{
		"id": "feed", "name": "Feed", "url": "https://provider.example/sub",
		"mode": "auto", "auto_update": false, "user_agent": "  " + strings.Repeat("B", 513) + "  ",
	}}})
	if err != nil {
		t.Fatal(err)
	}
	rejectedOverlong := do(t, h, http.MethodPut, "/api/config", string(overlongBody), "secret", lan)
	if rejectedOverlong.Code != http.StatusUnprocessableEntity || !strings.Contains(rejectedOverlong.Body.String(), "user_agent") ||
		!strings.Contains(rejectedOverlong.Body.String(), "512") || strings.Contains(rejectedOverlong.Body.String(), "BBBBBB") ||
		d.cfg.Subscriptions[0].UserAgent != limitUserAgent {
		t.Fatalf("overlong user_agent Apply: %d %s (applied %q)", rejectedOverlong.Code, rejectedOverlong.Body, d.cfg.Subscriptions[0].UserAgent)
	}
}

func TestSubscriptionPreviewBadURL(t *testing.T) {
	s, _ := newServer()
	w := do(t, s.Handler(), "POST", "/api/subscriptions/preview", `{"url":"ftp://x"}`, "secret", lan)
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("bad scheme: %d", w.Code)
	}
}

func TestSubscriptionRefresh(t *testing.T) {
	s, d := newServer()
	d.cfg.Subscriptions = []model.Subscription{{ID: "feed", URL: "https://provider.example/sub"}}
	h := s.Handler()
	if w := do(t, h, "POST", "/api/subscriptions/refresh", `{"id":"feed"}`, "secret", lan); w.Code != http.StatusOK {
		t.Fatalf("refresh: %d %s", w.Code, w.Body.String())
	}
	if w := do(t, h, "POST", "/api/subscriptions/refresh", `{"id":"missing"}`, "secret", lan); w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unknown id: %d", w.Code)
	}
	if w := do(t, h, "POST", "/api/subscriptions/refresh", `{"id":"feed"}`, "", lan); w.Code != http.StatusUnauthorized {
		t.Fatalf("without token: %d", w.Code)
	}
}

func TestSubscriptionApply(t *testing.T) {
	s, d := newServer()
	d.cfg.Subscriptions = []model.Subscription{{ID: "feed", URL: "https://provider.example/sub"}}
	d.cfg.Revision = "config-1"
	h := s.Handler()
	const current = `{"id":"feed","config_revision":"config-1","pending_revision":"pending-1"}`
	if w := do(t, h, "POST", "/api/subscriptions/apply", current, "secret", lan); w.Code != http.StatusConflict {
		t.Fatalf("withdrawn pending update: %d %s", w.Code, w.Body.String())
	}
	d.pendingApply, d.pendingRevision = "feed", "pending-1"
	for _, tc := range []struct {
		name, body string
		want       int
	}{
		{"current", current, http.StatusOK},
		{"stale config", `{"id":"feed","config_revision":"config-old","pending_revision":"pending-1"}`, http.StatusConflict},
		{"stale pending", `{"id":"feed","config_revision":"config-1","pending_revision":"pending-old"}`, http.StatusConflict},
		{"missing config", `{"id":"feed","pending_revision":"pending-1"}`, http.StatusConflict},
		{"missing pending", `{"id":"feed","config_revision":"config-1"}`, http.StatusConflict},
		{"unknown feed", `{"id":"missing","config_revision":"config-1","pending_revision":"pending-1"}`, http.StatusUnprocessableEntity},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if w := do(t, h, "POST", "/api/subscriptions/apply", tc.body, "secret", lan); w.Code != tc.want {
				t.Fatalf("want %d, got %d: %s", tc.want, w.Code, w.Body.String())
			}
		})
	}
}

func TestSubscriptionRequestGuards(t *testing.T) {
	s, d := newServer()
	d.cfg.Subscriptions = []model.Subscription{{ID: "feed", URL: "https://provider.example/sub"}}
	d.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
	h := s.Handler()
	for _, path := range []string{"/api/subscriptions/preview", "/api/subscriptions/refresh", "/api/subscriptions/apply"} {
		body := `{"id":"feed"}`
		if path == "/api/subscriptions/preview" {
			body = `{"url":"ftp://x"}`
		}
		// A cross-origin page on a trusted-network client must never reach
		// the fetch/refresh path, even though s.auth admits the peer tokenless.
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r.Host = routerHost
		r.RemoteAddr = lan
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", "http://evil.example")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Errorf("%s cross-origin: %d %s", path, w.Code, w.Body.String())
		}
		// Non-JSON media types are rejected before any body decoding.
		r = httptest.NewRequest("POST", path, strings.NewReader(body))
		r.Host = routerHost
		r.RemoteAddr = lan
		r.Header.Set("Content-Type", "text/plain")
		w = httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusUnsupportedMediaType {
			t.Errorf("%s text/plain: %d %s", path, w.Code, w.Body.String())
		}
		// Same-origin tokenless LAN requests still pass the guard.
		if w := do(t, h, "POST", path, body, "", lan); w.Code == http.StatusForbidden || w.Code == http.StatusUnsupportedMediaType {
			t.Errorf("%s trusted LAN blocked: %d %s", path, w.Code, w.Body.String())
		}
	}
}
