package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	routerTLSOrigin = "https://" + routerHost
	panelLoginJSON  = `{"token":"secret"}`
)

func servePanelRequest(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	r.RemoteAddr = lan
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func checkPanelCookie(t *testing.T, w *httptest.ResponseRecorder, secure bool) *http.Cookie {
	t.Helper()
	cookies := w.Result().Cookies()
	require.Equal(t, http.StatusOK, w.Code, "session response: %s", w.Body)
	require.Equal(t, "no-store", w.Header().Get("Cache-Control"), "session response: %s", w.Body)
	require.NotEmpty(t, cookies, "session response: %d %s", w.Code, w.Body)
	c := cookies[0]
	name := "keenproxy_token"
	if secure {
		name = "__Host-keenproxy_session"
	}
	require.Equal(t, name, c.Name, "incorrect session cookie scope or security attributes")
	require.Equal(t, "/", c.Path, "incorrect session cookie scope or security attributes")
	require.Empty(t, c.Domain, "incorrect session cookie scope or security attributes")
	require.Equal(t, secure, c.Secure, "incorrect session cookie scope or security attributes")
	require.True(t, c.HttpOnly, "incorrect session cookie scope or security attributes")
	require.Equal(t, http.SameSiteStrictMode, c.SameSite, "incorrect session cookie scope or security attributes")
	return c
}

func loginPanelSession(t *testing.T, h http.Handler, origin string, previous ...*http.Cookie) *http.Cookie {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, origin+"/api/login", strings.NewReader(panelLoginJSON))
	r.Header.Set("Origin", origin)
	r.Header.Set("Content-Type", "application/json; charset=utf-8")
	for _, c := range previous {
		r.AddCookie(c)
	}
	w := servePanelRequest(h, r)
	c := checkPanelCookie(t, w, origin == routerTLSOrigin)
	cookies := w.Result().Cookies()
	want := 1
	if origin == routerTLSOrigin {
		if _, err := r.Cookie("keenproxy_token"); err == nil {
			want = 2
		}
	}
	require.Len(t, cookies, want)
	if want == 2 {
		legacy := cookies[1]
		require.Equal(t, "keenproxy_token", legacy.Name, "HTTPS sign-in did not expire the legacy cookie")
		require.Equal(t, "/", legacy.Path, "HTTPS sign-in did not expire the legacy cookie")
		require.Empty(t, legacy.Domain, "HTTPS sign-in did not expire the legacy cookie")
		require.True(t, legacy.Secure, "HTTPS sign-in did not expire the legacy cookie")
		require.Empty(t, legacy.Value, "HTTPS sign-in did not expire the legacy cookie")
		require.Negative(t, legacy.MaxAge, "HTTPS sign-in did not expire the legacy cookie")
		require.True(t, legacy.Expires.Before(time.Now()), "HTTPS sign-in did not expire the legacy cookie")
	}
	require.NotEmpty(t, c.Value, "sign-in did not issue an opaque expiring session")
	require.NotEqual(t, "secret", c.Value, "sign-in did not issue an opaque expiring session")
	require.Equal(t, int(panelSessionTTL/time.Second), c.MaxAge, "sign-in did not issue an opaque expiring session")
	require.True(t, c.Expires.After(time.Now()), "sign-in did not issue an opaque expiring session")
	return c
}

func logoutPanelSession(t *testing.T, h http.Handler, origin string, cookie *http.Cookie) *http.Cookie {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, origin+"/api/logout", nil)
	r.Header.Set("Origin", origin)
	r.AddCookie(cookie)
	return checkPanelCookie(t, servePanelRequest(h, r), origin == routerTLSOrigin)
}

func checkPanelSession(t *testing.T, h http.Handler, origin string, cookie *http.Cookie, want int) {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, origin+"/api/status", nil)
	r.AddCookie(cookie)
	w := servePanelRequest(h, r)
	require.Equal(t, want, w.Code, "%s: session status", origin)
}

func TestPanelSessionLifecycle(t *testing.T) {
	for _, origin := range []string{routerOrigin, routerTLSOrigin} {
		t.Run(origin, func(t *testing.T) {
			s, _ := newServer()
			h := s.Handler()
			legacy := &http.Cookie{Name: "keenproxy_token", Value: s.Token}
			checkPanelSession(t, h, origin, legacy, http.StatusUnauthorized)
			first := loginPanelSession(t, h, origin, legacy)
			other := loginPanelSession(t, h, origin)
			require.NotEqual(t, first.Value, other.Value, "two logins got the same session")
			checkPanelSession(t, h, origin, first, http.StatusOK)
			replacement := loginPanelSession(t, h, origin, first)
			checkPanelSession(t, h, origin, first, http.StatusUnauthorized)

			r := httptest.NewRequest(http.MethodGet, origin+"/api/session", nil)
			r.AddCookie(replacement)
			w := servePanelRequest(h, r)
			var state struct{ Authed bool }
			require.Equal(t, http.StatusOK, w.Code, "panel did not recognize the new login: %s", w.Body)
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &state), "panel did not recognize the new login: %s", w.Body)
			require.True(t, state.Authed, "panel did not recognize the new login: %s", w.Body)

			deleted := logoutPanelSession(t, h, origin, replacement)
			require.Empty(t, deleted.Value, "logout did not expire the session cookie")
			require.Negative(t, deleted.MaxAge, "logout did not expire the session cookie")
			require.False(t, deleted.Expires.IsZero(), "logout did not expire the session cookie")
			require.True(t, deleted.Expires.Before(time.Now()), "logout did not expire the session cookie")
			checkPanelSession(t, h, origin, replacement, http.StatusUnauthorized)
			checkPanelSession(t, h, origin, other, http.StatusOK)
			checkPanelSession(t, (&Server{D: s.D, Token: s.Token}).Handler(), origin, other, http.StatusUnauthorized)
		})
	}
}

func TestPanelSessionTransport(t *testing.T) {
	s, _ := newServer()
	h := s.Handler()
	secureCookie := loginPanelSession(t, h, routerTLSOrigin)
	checkPanelSession(t, h, routerTLSOrigin, secureCookie, http.StatusOK)

	r := httptest.NewRequest(http.MethodGet, routerOrigin+"/api/status", nil)
	r.Header.Set("X-Forwarded-Proto", "https")
	r.AddCookie(secureCookie)
	require.Equal(t, http.StatusUnauthorized, servePanelRequest(h, r).Code, "HTTPS session was accepted over HTTP")

	r = httptest.NewRequest(http.MethodPost, routerOrigin+"/api/login", strings.NewReader(panelLoginJSON))
	r.Header.Set("Origin", routerOrigin)
	// Browsers do not send the remaining Secure cookie over plain HTTP.
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("Content-Type", "application/json")
	plainCookie := checkPanelCookie(t, servePanelRequest(h, r), false)
	require.NotEqual(t, secureCookie.Name, plainCookie.Name, "a browser can reject HTTP sign-in when the Secure cookie has the same name")
	checkPanelSession(t, h, routerOrigin, plainCookie, http.StatusOK)
	checkPanelSession(t, h, routerTLSOrigin, plainCookie, http.StatusUnauthorized)
}

func TestPanelSessionExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := newServer()
		h := s.Handler()
		cookie := loginPanelSession(t, h, routerOrigin)
		time.Sleep(panelSessionTTL - time.Second)
		checkPanelSession(t, h, routerOrigin, cookie, http.StatusOK)
		time.Sleep(time.Second)
		checkPanelSession(t, h, routerOrigin, cookie, http.StatusUnauthorized)
	})
}

func TestPanelSessionCapacity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := newServer()
		h := s.Handler()
		oldest := loginPanelSession(t, h, routerOrigin)
		for range panelSessionLimit - 1 {
			time.Sleep(time.Nanosecond)
			loginPanelSession(t, h, routerOrigin)
		}
		checkPanelSession(t, h, routerOrigin, oldest, http.StatusOK)
		time.Sleep(time.Nanosecond)
		newest := loginPanelSession(t, h, routerOrigin)
		checkPanelSession(t, h, routerOrigin, oldest, http.StatusUnauthorized)
		checkPanelSession(t, h, routerOrigin, newest, http.StatusOK)
	})
}

func TestPanelSessionRequestGuards(t *testing.T) {
	s, _ := newServer()
	h := s.Handler()
	cookie := loginPanelSession(t, h, routerOrigin)
	for _, tc := range []struct {
		name, path, requestOrigin, fetchSite, media, body string
		want                                              int
	}{
		{"non-JSON login", "/api/login", routerOrigin, "", "text/plain", panelLoginJSON, http.StatusUnsupportedMediaType},
		{"trailing login data", "/api/login", routerOrigin, "", "application/json", panelLoginJSON + ` null`, http.StatusBadRequest},
		{"cross-origin login", "/api/login", "http://other.example", "", "application/json", panelLoginJSON, http.StatusForbidden},
		{"cross-origin logout", "/api/logout", "http://other.example", "", "", "", http.StatusForbidden},
		{"cross-scheme logout", "/api/logout", routerTLSOrigin, "", "", "", http.StatusForbidden},
		{"fetch metadata", "/api/logout", "", "same-site", "", "", http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, routerOrigin+tc.path, strings.NewReader(tc.body))
			r.AddCookie(cookie)
			r.Header.Set("Origin", tc.requestOrigin)
			r.Header.Set("Sec-Fetch-Site", tc.fetchSite)
			r.Header.Set("Content-Type", tc.media)
			w := servePanelRequest(h, r)
			require.Equal(t, tc.want, w.Code, "invalid request not rejected: %s", w.Body)
			require.Empty(t, w.Header().Get("Set-Cookie"), "invalid request not rejected: %s", w.Body)
		})
	}
	checkPanelSession(t, h, routerOrigin, cookie, http.StatusOK)
}

func TestPanelSessionAuthorizesPanelAccessChange(t *testing.T) {
	s, d := newServer()
	d.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
	h := s.Handler()
	const body = `{"api":{"listen":"0.0.0.0:8086","token_file":"/opt/etc/keenproxy/new-token","no_token_from":["192.168.7.0/24"]}}`
	r := httptest.NewRequest(http.MethodPut, routerOrigin+"/api/config", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.AddCookie(loginPanelSession(t, h, routerOrigin))
	w := servePanelRequest(h, r)
	require.Equal(t, http.StatusOK, w.Code, "session did not authorize management change: %s", w.Body)
	require.NotNil(t, d.applied, "session did not authorize management change: %s", w.Body)
	require.Equal(t, "/opt/etc/keenproxy/new-token", d.applied.API.TokenFile, "session did not authorize management change: %s", w.Body)
}

func TestPanelSessionJournalStream(t *testing.T) {
	for _, tc := range []struct {
		name                string
		idle, expire, trust bool
	}{
		{name: "revoked during live events"},
		{name: "revoked while idle", idle: true},
		{name: "expired during live events", expire: true},
		{name: "trusted peer stays authorized", trust: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, d := newServer()
				if tc.trust {
					d.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
				}
				h := s.Handler()
				cookie := loginPanelSession(t, h, routerOrigin)
				if tc.expire {
					time.Sleep(panelSessionTTL - time.Second)
				}

				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				r := httptest.NewRequestWithContext(ctx, http.MethodGet, routerOrigin+"/api/journal/system/stream", nil)
				r.RemoteAddr = lan
				r.AddCookie(cookie)
				opened := make(chan bool, 1)
				w := &journalRecorder{ResponseRecorder: httptest.NewRecorder()}
				w.report = func() {
					opened <- w.Code == http.StatusOK && strings.Contains(w.Body.String(), ": ok\n\n")
				}
				closed := make(chan struct{})
				go func() {
					defer close(closed)
					h.ServeHTTP(w, r)
				}()
				synctest.Wait()
				select {
				case ok := <-opened:
					require.True(t, ok, "invalid journal stream response")
				default:
					require.Fail(t, "journal stream did not open")
				}

				if tc.expire {
					time.Sleep(time.Second)
				} else {
					logoutPanelSession(t, h, routerOrigin, cookie)
				}
				if tc.idle {
					time.Sleep(time.Minute)
				} else {
					d.journals[journal.System].Add(journal.Entry{Message: "new journal entry"})
				}
				synctest.Wait()
				select {
				case <-closed:
					require.False(t, tc.trust, "logout closed the independently authorized stream")
				default:
					require.True(t, tc.trust, "invalid session kept the stream open")
				}
				cancel()
				<-closed
				require.Equal(t, tc.trust, strings.Contains(w.Body.String(), "new journal entry"), "journal delivery under the current authorization")
			})
		})
	}
}

func TestLoadTokenRetainsExistingPlaceholder(t *testing.T) {
	const placeholder = "synthetic test placeholder"
	const fixture = " \t" + placeholder + "\r\n"
	path := filepath.Join(t.TempDir(), "placeholder.txt")
	require.NoError(t, os.WriteFile(path, []byte(fixture), 0600))

	got, created, err := LoadToken(path)
	assert.NoError(t, err)
	assert.False(t, created)
	assert.Equal(t, placeholder, got)

	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, fixture, string(raw), "loading the existing placeholder changed its file contents")
}

func TestPanelAccessNativeRuleSetsViaApplyAPI(t *testing.T) {
	const (
		catalogURL = "https://catalog.example/geosite.dat"
		feedURL    = "https://lists.example/feed-a.srs"
	)
	s, d := nativeSRSTestServer(t)
	d.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
	d.cfg.GeoSiteURL = catalogURL

	digestA, err := d.StageNativeSRS(t.Context(), []byte("srs-a"))
	require.NoError(t, err)
	digestB, err := d.StageNativeSRS(t.Context(), []byte("srs-b"))
	require.NoError(t, err)
	digestRefreshed, err := d.StageNativeSRS(t.Context(), []byte("srs-a-refreshed"))
	require.NoError(t, err)

	feedA := model.NativeRuleSet{ID: "feed-a", Name: "Feed A", Digest: digestA, URL: feedURL}
	geoA := model.NativeRuleSet{ID: "geo-a", Name: "Geo A", Digest: digestA, URL: catalogURL, GeoSiteTags: "github"}
	d.cfg.NativeRuleSets = []model.NativeRuleSet{feedA, geoA}

	h := s.Handler()
	put := func(t *testing.T, cfg *model.Config, token string) *http.Response {
		t.Helper()
		raw, err := json.Marshal(cfg)
		require.NoError(t, err)
		w := do(t, h, http.MethodPut, "/api/config", string(raw), token, lan)
		return w.Result()
	}

	assertRefused := func(t *testing.T, name string, mutate func(*model.Config)) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			before := d.cfg.Clone()
			d.applied = nil
			draft := d.cfg.Clone()
			mutate(draft)
			raw, err := json.Marshal(draft)
			require.NoError(t, err)
			w := do(t, h, http.MethodPut, "/api/config", string(raw), "", lan)
			require.Equal(t, http.StatusForbidden, w.Code, "PUT body %s", w.Body)
			var refusal struct{ Error, Code string }
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &refusal), "unexpected refusal body: %s", w.Body)
			require.Equal(t, "panel_token_required", refusal.Code, "unexpected refusal body: %s", w.Body)
			require.Contains(t, refusal.Error, "panel token required", "unexpected refusal body: %s", w.Body)
			require.Nil(t, d.applied, "refused PUT altered committed state")
			require.Equal(t, before.GeoSiteURL, d.cfg.GeoSiteURL, "refused PUT altered committed state")
			require.Equal(t, before.NativeRuleSets, d.cfg.NativeRuleSets, "refused PUT altered committed state")
		})
	}

	assertRefused(t, "add new native SRS source without token", func(c *model.Config) {
		c.NativeRuleSets = append(c.NativeRuleSets, model.NativeRuleSet{
			ID: "feed-b", Name: "Feed B", Digest: digestB, URL: "https://lists.example/feed-b.srs",
		})
	})
	assertRefused(t, "retarget existing source URL without token", func(c *model.Config) {
		c.NativeRuleSets[0].URL = "https://lists.example/retargeted.srs"
	})
	assertRefused(t, "change GeoSite selection tags without token", func(c *model.Config) {
		c.NativeRuleSets[1].GeoSiteTags = "github,openai"
	})
	assertRefused(t, "change GeoSite catalog URL without token", func(c *model.Config) {
		c.GeoSiteURL = "https://mirror.example/geosite.dat"
		c.NativeRuleSets[1].URL = c.GeoSiteURL
	})

	t.Run("reorder unchanged sources without token", func(t *testing.T) {
		draft := d.cfg.Clone()
		draft.NativeRuleSets = []model.NativeRuleSet{geoA, feedA}
		resp := put(t, draft, "")
		defer resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode, "PUT reorder without token")
	})

	t.Run("digest change and normal routing edit without token", func(t *testing.T) {
		draft := d.cfg.Clone()
		for i := range draft.NativeRuleSets {
			if draft.NativeRuleSets[i].ID == "feed-a" {
				draft.NativeRuleSets[i].Digest = digestRefreshed
				draft.NativeRuleSets[i].Name = "Feed A updated"
			}
		}
		draft.Groups = append(draft.Groups, model.Group{
			Name: "Routed", Target: model.TargetDirect, NativeRuleSets: []string{"feed-a"},
		})
		resp := put(t, draft, "")
		defer resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode, "PUT routing edit without token")
		require.Len(t, d.cfg.Groups, 1, "routing edit not committed: %+v", d.cfg.Groups)
		require.Equal(t, "Routed", d.cfg.Groups[0].Name, "routing edit not committed: %+v", d.cfg.Groups)
	})

	t.Run("add new native SRS source with token", func(t *testing.T) {
		draft := d.cfg.Clone()
		draft.NativeRuleSets = append(draft.NativeRuleSets, model.NativeRuleSet{
			ID: "feed-b", Name: "Feed B", Digest: digestB, URL: "https://lists.example/feed-b.srs",
		})
		resp := put(t, draft, s.Token)
		defer resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode, "PUT add source with token")
		require.Len(t, d.cfg.NativeRuleSets, 3, "new source not committed: %+v", d.cfg.NativeRuleSets)
	})
}
