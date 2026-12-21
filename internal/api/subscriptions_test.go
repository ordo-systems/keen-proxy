package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
	require.Equal(t, http.StatusOK, w.Code, "preview: %s", w.Body.String())
	var out struct {
		Servers  []map[string]any `json:"servers"`
		Userinfo *struct {
			Total int64 `json:"total"`
		} `json:"userinfo"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &out))
	require.Len(t, out.Servers, 2, "servers: %v", out.Servers)
	assert.Equal(t, "vless", out.Servers[0]["protocol"], "metadata: %v", out.Servers[0])
	assert.Equal(t, "a.example", out.Servers[0]["server"], "metadata: %v", out.Servers[0])
	if assert.NotNil(t, out.Userinfo, "userinfo") {
		assert.Equal(t, int64(3), out.Userinfo.Total, "userinfo: %+v", out.Userinfo)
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
	require.Equal(t, http.StatusOK, w.Code, "preview: %s", w.Body.String())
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
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &out))
	want := server{Name: "Loopback Shadowsocks", Type: model.ConnSingBox, Protocol: "shadowsocks", Server: "127.0.0.1", Port: 8388}
	require.Equal(t, []server{want}, out.Servers, "preview servers")
	require.NotContains(t, w.Body.String(), "sample-preview-password", "preview exposed the provider password")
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
		require.Equal(t, http.StatusUnprocessableEntity, w.Code, "trusted LAN without a valid token: %s", w.Body.String())
		require.Contains(t, w.Body.String(), "subscription destination is not allowed", "trusted LAN without a valid token")
	}
	require.Zero(t, calls.Load(), "local feed received calls without token authentication")

	r := httptest.NewRequest("POST", path, strings.NewReader(body))
	r.Host, r.RemoteAddr = routerHost, lan
	r.Header.Set("Content-Type", "application/json")
	r.AddCookie(loginPanelSession(t, h, routerOrigin))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	require.Equal(t, http.StatusOK, w.Code, "trusted LAN with a valid session cookie: %s", w.Body.String())
	require.Equal(t, int32(1), calls.Load(), "trusted LAN with a valid session cookie")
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
	require.NoError(t, os.Chmod(dir, 0o700))
	path := filepath.Join(dir, "config.yaml")
	fake.feedDaemon = daemon.New(daemon.Options{ConfigPath: path})
	h := s.Handler()
	const endpoint = "/api/subscriptions/preview"
	const optIn = `,"send_hwid":true`
	body := func(option string) string { return `{"url":"` + feed.URL + `"` + option + `}` }
	w := do(t, h, "POST", endpoint, body(optIn), "", lan)
	require.Equal(t, http.StatusForbidden, w.Code, "tokenless HWID preview: %s", w.Body.String())
	_, err := os.Stat(path + ".installation-secret")
	require.ErrorIs(t, err, os.ErrNotExist, "tokenless preview accessed the identity store")
	select {
	case <-received:
		require.Fail(t, "tokenless HWID preview contacted the feed")
	default:
	}

	preview := func(option string) string {
		t.Helper()
		w := do(t, h, "POST", endpoint, body(option), "secret", lan)
		require.Equal(t, http.StatusOK, w.Code, "preview: %s", w.Body.String())
		id := <-received
		if id != "" {
			require.NotContains(t, w.Body.String(), id, "preview exposed the installation ID")
		}
		return id
	}
	require.Empty(t, preview(""), "preview sent the installation ID by default")
	require.NotEmpty(t, preview(optIn), "opted-in preview did not send the installation ID")
	require.Empty(t, preview(`,"send_hwid":false`), "opted-out preview sent the installation ID")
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
	require.Equal(t, want, w.Code, "body: %s", w.Body.String())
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
		require.Equal(t, http.StatusOK, w.Code, "preview: %s", w.Body)
		select {
		case got := <-requests:
			require.Equal(t, want, got.userAgent, "preview User-Agent")
			require.Empty(t, got.hwid, "preview sent installation ID without opt-in")
			require.NotContains(t, w.Body.String(), got.userAgent, "preview response exposed the User-Agent")
		default:
			require.Fail(t, "preview did not contact the feed")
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
		require.NoError(t, err)
		w := preview(t, "secret", string(body))
		require.Equal(t, http.StatusUnprocessableEntity, w.Code, "overlong User-Agent preview: %s", w.Body)
		require.Contains(t, w.Body.String(), "user_agent")
		require.Contains(t, w.Body.String(), "512")
		require.NotContains(t, w.Body.String(), "BBBBBB")
		select {
		case got := <-requests:
			require.Failf(t, "overlong User-Agent contacted the feed", "%+v", got)
		default:
		}
	})

	for i, userAgent := range []string{
		"Provider\tClient", "Provider\r\nX-Injected: yes", "Provider\nClient", "Provider\rClient",
		"\x00", "Provider\x7fClient",
	} {
		t.Run("invalid "+strconv.Itoa(i), func(t *testing.T) {
			body, err := json.Marshal(map[string]any{"url": feed.URL, "user_agent": userAgent})
			require.NoError(t, err)
			w := preview(t, "secret", string(body))
			require.Equal(t, http.StatusUnprocessableEntity, w.Code, "invalid User-Agent preview: %s", w.Body)
			require.Contains(t, w.Body.String(), "user_agent")
			select {
			case got := <-requests:
				require.Failf(t, "invalid User-Agent contacted the feed", "%+v", got)
			default:
			}
		})
	}

	w := preview(t, "", `{"url":"`+feed.URL+`","send_hwid":true,"user_agent":"ProviderClient/1.2"}`)
	require.Equal(t, http.StatusForbidden, w.Code, "tokenless HWID preview with custom User-Agent: %s", w.Body)
	select {
	case got := <-requests:
		require.Failf(t, "tokenless HWID preview contacted the feed", "%+v", got)
	default:
	}

	t.Run("authenticated HWID with custom User-Agent", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.Chmod(dir, 0o700))
		d.feedDaemon = daemon.New(daemon.Options{ConfigPath: filepath.Join(dir, "config.yaml")})
		body, err := json.Marshal(map[string]any{
			"url": feed.URL, "send_hwid": true, "user_agent": "  ProviderClient/1.2  ",
		})
		require.NoError(t, err)
		w := preview(t, "secret", string(body))
		require.Equal(t, http.StatusOK, w.Code, "authenticated HWID preview: %s", w.Body)
		select {
		case got := <-requests:
			require.Equal(t, "ProviderClient/1.2", got.userAgent, "authenticated preview User-Agent")
			require.NotEmpty(t, got.hwid, "authenticated preview X-Hwid")
			require.NotContains(t, w.Body.String(), got.hwid, "preview response exposed the installation ID")
			require.NotContains(t, w.Body.String(), got.userAgent, "preview response exposed the User-Agent")
		default:
			require.Fail(t, "authenticated HWID preview did not contact the feed")
		}
	})
}

func TestSubscriptionUserAgentConfigContract(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	importYAML := func(t *testing.T, document string) *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(map[string]string{"yaml": document})
		require.NoError(t, err)
		return do(t, h, http.MethodPost, "/api/config/import", string(body), "secret", lan)
	}

	const validYAML = "schema_version: 1\nsubscriptions:\n  - id: feed\n    name: Feed\n    url: 'https://provider.example/sub'\n    mode: auto\n    auto_update: false\n    user_agent: '  ProviderClient/1.2  '\n"
	preview := importYAML(t, validYAML)
	require.Equal(t, http.StatusOK, preview.Code, "YAML preview: %s", preview.Body)
	require.Zero(t, d.applyCalls)
	var draft model.Config
	require.NoError(t, json.Unmarshal(preview.Body.Bytes(), &draft), "YAML preview: %s", preview.Body)
	require.Len(t, draft.Subscriptions, 1, "YAML preview: %s", preview.Body)
	require.Equal(t, "ProviderClient/1.2", draft.Subscriptions[0].UserAgent, "YAML preview did not trim user_agent")
	applied := do(t, h, http.MethodPut, "/api/config", preview.Body.String(), "secret", lan)
	require.Equal(t, http.StatusOK, applied.Code, "Apply user_agent: %s", applied.Body)
	require.Contains(t, applied.Body.String(), `"user_agent":"ProviderClient/1.2"`)
	require.Equal(t, "ProviderClient/1.2", d.cfg.Subscriptions[0].UserAgent, "applied User-Agent")

	clearBody, err := json.Marshal(map[string]any{"subscriptions": []map[string]any{{
		"id": "feed", "name": "Feed", "url": "https://provider.example/sub",
		"mode": "auto", "auto_update": false, "user_agent": "   ",
	}}})
	require.NoError(t, err)
	cleared := do(t, h, http.MethodPut, "/api/config", string(clearBody), "secret", lan)
	require.Equal(t, http.StatusOK, cleared.Code, "clear user_agent: %s", cleared.Body)
	require.NotContains(t, cleared.Body.String(), "user_agent")
	require.Empty(t, d.cfg.Subscriptions[0].UserAgent)

	badBody, err := json.Marshal(map[string]any{"subscriptions": []map[string]any{{
		"id": "feed", "name": "Feed", "url": "https://provider.example/sub",
		"mode": "auto", "auto_update": false, "user_agent": "ProviderClient\r\nX-Injected: yes",
	}}})
	require.NoError(t, err)
	rejected := do(t, h, http.MethodPut, "/api/config", string(badBody), "secret", lan)
	require.Equal(t, http.StatusUnprocessableEntity, rejected.Code, "invalid user_agent Apply: %s", rejected.Body)
	require.Contains(t, rejected.Body.String(), "user_agent")
	require.Empty(t, d.cfg.Subscriptions[0].UserAgent)
	badYAML := importYAML(t, "schema_version: 1\nsubscriptions:\n  - id: feed\n    name: Feed\n    url: 'https://provider.example/sub'\n    mode: auto\n    user_agent: \"ProviderClient\tX\"\n")
	require.Equal(t, http.StatusBadRequest, badYAML.Code, "invalid YAML user_agent import: %s", badYAML.Body)
	require.Contains(t, badYAML.Body.String(), "user_agent")

	limitUserAgent := strings.Repeat("A", 512)
	limitYAML := "schema_version: 1\nsubscriptions:\n  - id: feed\n    name: Feed\n    url: 'https://provider.example/sub'\n    mode: auto\n    user_agent: '  " + limitUserAgent + "  '\n"
	limitPreview := importYAML(t, limitYAML)
	var limitDraft model.Config
	require.Equal(t, http.StatusOK, limitPreview.Code, "512-byte YAML user_agent preview: %s", limitPreview.Body)
	require.NoError(t, json.Unmarshal(limitPreview.Body.Bytes(), &limitDraft), "512-byte YAML user_agent preview: %s", limitPreview.Body)
	require.Len(t, limitDraft.Subscriptions, 1)
	require.Equal(t, limitUserAgent, limitDraft.Subscriptions[0].UserAgent)
	overlongYAML := "schema_version: 1\nsubscriptions:\n  - id: feed\n    name: Feed\n    url: 'https://provider.example/sub'\n    mode: auto\n    user_agent: '  " + strings.Repeat("B", 513) + "  '\n"
	rejectedYAML := importYAML(t, overlongYAML)
	require.Equal(t, http.StatusBadRequest, rejectedYAML.Code, "overlong YAML user_agent import: %s", rejectedYAML.Body)
	require.Contains(t, rejectedYAML.Body.String(), "user_agent")
	require.Contains(t, rejectedYAML.Body.String(), "512")
	require.NotContains(t, rejectedYAML.Body.String(), "BBBBBB")

	limitBody, err := json.Marshal(map[string]any{"subscriptions": []map[string]any{{
		"id": "feed", "name": "Feed", "url": "https://provider.example/sub",
		"mode": "auto", "auto_update": false, "user_agent": "  " + limitUserAgent + "  ",
	}}})
	require.NoError(t, err)
	appliedLimit := do(t, h, http.MethodPut, "/api/config", string(limitBody), "secret", lan)
	require.Equal(t, http.StatusOK, appliedLimit.Code, "512-byte user_agent Apply: %s", appliedLimit.Body)
	require.Equal(t, limitUserAgent, d.cfg.Subscriptions[0].UserAgent)
	overlongBody, err := json.Marshal(map[string]any{"subscriptions": []map[string]any{{
		"id": "feed", "name": "Feed", "url": "https://provider.example/sub",
		"mode": "auto", "auto_update": false, "user_agent": "  " + strings.Repeat("B", 513) + "  ",
	}}})
	require.NoError(t, err)
	rejectedOverlong := do(t, h, http.MethodPut, "/api/config", string(overlongBody), "secret", lan)
	require.Equal(t, http.StatusUnprocessableEntity, rejectedOverlong.Code, "overlong user_agent Apply: %s", rejectedOverlong.Body)
	require.Contains(t, rejectedOverlong.Body.String(), "user_agent")
	require.Contains(t, rejectedOverlong.Body.String(), "512")
	require.NotContains(t, rejectedOverlong.Body.String(), "BBBBBB")
	require.Equal(t, limitUserAgent, d.cfg.Subscriptions[0].UserAgent)
}

func TestSubscriptionPreviewBadURL(t *testing.T) {
	s, _ := newServer()
	w := do(t, s.Handler(), "POST", "/api/subscriptions/preview", `{"url":"ftp://x"}`, "secret", lan)
	require.Equal(t, http.StatusUnprocessableEntity, w.Code, "bad scheme")
}

func TestSubscriptionRefresh(t *testing.T) {
	s, d := newServer()
	d.cfg.Subscriptions = []model.Subscription{{ID: "feed", URL: "https://provider.example/sub"}}
	h := s.Handler()
	w := do(t, h, "POST", "/api/subscriptions/refresh", `{"id":"feed"}`, "secret", lan)
	require.Equal(t, http.StatusOK, w.Code, "refresh: %s", w.Body.String())
	require.Equal(t, http.StatusUnprocessableEntity, do(t, h, "POST", "/api/subscriptions/refresh", `{"id":"missing"}`, "secret", lan).Code, "unknown id")
	require.Equal(t, http.StatusUnauthorized, do(t, h, "POST", "/api/subscriptions/refresh", `{"id":"feed"}`, "", lan).Code, "without token")
}

func TestSubscriptionApply(t *testing.T) {
	s, d := newServer()
	d.cfg.Subscriptions = []model.Subscription{{ID: "feed", URL: "https://provider.example/sub"}}
	d.cfg.Revision = "config-1"
	h := s.Handler()
	const current = `{"id":"feed","config_revision":"config-1","pending_revision":"pending-1"}`
	w := do(t, h, "POST", "/api/subscriptions/apply", current, "secret", lan)
	require.Equal(t, http.StatusConflict, w.Code, "withdrawn pending update: %s", w.Body.String())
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
			w := do(t, h, "POST", "/api/subscriptions/apply", tc.body, "secret", lan)
			require.Equal(t, tc.want, w.Code, "body: %s", w.Body.String())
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
		assert.Equal(t, http.StatusForbidden, w.Code, "%s cross-origin: %s", path, w.Body.String())
		// Non-JSON media types are rejected before any body decoding.
		r = httptest.NewRequest("POST", path, strings.NewReader(body))
		r.Host = routerHost
		r.RemoteAddr = lan
		r.Header.Set("Content-Type", "text/plain")
		w = httptest.NewRecorder()
		h.ServeHTTP(w, r)
		assert.Equal(t, http.StatusUnsupportedMediaType, w.Code, "%s text/plain: %s", path, w.Body.String())
		// Same-origin tokenless LAN requests still pass the guard.
		w = do(t, h, "POST", path, body, "", lan)
		assert.NotEqual(t, http.StatusForbidden, w.Code, "%s trusted LAN blocked: %s", path, w.Body.String())
		assert.NotEqual(t, http.StatusUnsupportedMediaType, w.Code, "%s trusted LAN blocked: %s", path, w.Body.String())
	}
}

type previewResponseDaemon struct {
	Daemon
	body     string
	userinfo *subscription.Userinfo
	err      error
}

func (d previewResponseDaemon) FetchSubscription(_ context.Context, url string, _ bool, _ string, _ subscription.DestinationPolicy) ([]byte, *subscription.Userinfo, error) {
	if url != "https://feed.invalid/list" {
		return nil, nil, errors.New("unknown fixture URL")
	}
	return []byte(d.body), d.userinfo, d.err
}

func TestSubscriptionPreviewResponseRegression(t *testing.T) {
	const request = `{"url":" https://feed.invalid/list "}`
	for _, tc := range []struct {
		name    string
		request string
		feed    previewResponseDaemon
		status  int
		want    string
	}{
		{
			name: "ordered_link_preview", request: request,
			feed: previewResponseDaemon{
				body:     "provider notice\nsocks5://192.0.2.10:1080#North\nsocks5://192.0.2.11:2080#South",
				userinfo: &subscription.Userinfo{Upload: 5, Download: 17, Total: 256, Expire: 12345},
			},
			status: http.StatusOK,
			want: `{"servers":[
				{"name":"North","type":"link","protocol":"socks","server":"192.0.2.10","port":1080},
				{"name":"South","type":"link","protocol":"socks","server":"192.0.2.11","port":2080}],
				"userinfo":{"upload":5,"download":17,"total":256,"expire":12345}}`,
		},
		{
			name: "raw_preview_without_accounting", request: request,
			feed:   previewResponseDaemon{body: `[{"tag":"East","type":"socks","server":"192.0.2.12","server_port":3080,"version":"5"}]`},
			status: http.StatusOK,
			want:   `{"servers":[{"name":"East","type":"singbox","protocol":"socks","server":"192.0.2.12","port":3080}],"userinfo":null}`,
		},
		{
			name: "malformed_request", request: `{"url":`, status: http.StatusBadRequest,
			want: `{"error":"invalid request"}`,
		},
		{
			name: "feed_unavailable", request: request,
			feed: previewResponseDaemon{err: errors.New("fixture feed unavailable")}, status: http.StatusUnprocessableEntity,
			want: `{"error":"fixture feed unavailable"}`,
		},
		{
			name: "empty_feed", request: request, status: http.StatusUnprocessableEntity,
			want: `{"error":"subscription response is empty"}`,
		},
		{
			name: "unsupported_profile_parameters", request: request,
			feed:   previewResponseDaemon{body: `[{"tag":"East","type":"socks","server":"192.0.2.12","server_port":3080,"version":"unknown"}]`},
			status: http.StatusUnprocessableEntity,
			want:   `{"error":"core rejected connection parameters: check type, required fields, and keys"}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := Server{D: tc.feed}
			r := httptest.NewRequest(http.MethodPost, "/api/subscriptions/preview", strings.NewReader(tc.request))
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			s.subscriptionPreview(w, r)

			require.Equal(t, tc.status, w.Code, "preview body: %s", w.Body)
			require.JSONEq(t, tc.want, w.Body.String())
		})
	}
}
