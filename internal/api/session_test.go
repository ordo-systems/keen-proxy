package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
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
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || len(cookies) == 0 {
		t.Fatalf("session response: %d, %d cookies, %s", w.Code, len(cookies), w.Body)
	}
	c := cookies[0]
	name := "keenproxy_token"
	if secure {
		name = "__Host-keenproxy_session"
	}
	if c.Name != name || c.Path != "/" || c.Domain != "" || c.Secure != secure ||
		!c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Fatal("incorrect session cookie scope or security attributes")
	}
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
	if len(cookies) != want {
		t.Fatalf("got %d cookies, want %d", len(cookies), want)
	}
	if want == 2 {
		legacy := cookies[1]
		if legacy.Name != "keenproxy_token" || legacy.Path != "/" || legacy.Domain != "" ||
			!legacy.Secure || legacy.Value != "" || legacy.MaxAge >= 0 || !legacy.Expires.Before(time.Now()) {
			t.Fatal("HTTPS sign-in did not expire the legacy cookie")
		}
	}
	if c.Value == "" || c.Value == "secret" || c.MaxAge != int(panelSessionTTL/time.Second) || !c.Expires.After(time.Now()) {
		t.Fatal("sign-in did not issue an opaque expiring session")
	}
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
	if w := servePanelRequest(h, r); w.Code != want {
		t.Fatalf("%s: session returned %d, want %d", origin, w.Code, want)
	}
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
			if first.Value == other.Value {
				t.Fatal("two logins got the same session")
			}
			checkPanelSession(t, h, origin, first, http.StatusOK)
			replacement := loginPanelSession(t, h, origin, first)
			checkPanelSession(t, h, origin, first, http.StatusUnauthorized)

			r := httptest.NewRequest(http.MethodGet, origin+"/api/session", nil)
			r.AddCookie(replacement)
			w := servePanelRequest(h, r)
			var state struct{ Authed bool }
			if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &state) != nil || !state.Authed {
				t.Fatalf("panel did not recognize the new login: %d %s", w.Code, w.Body)
			}

			deleted := logoutPanelSession(t, h, origin, replacement)
			if deleted.Value != "" || deleted.MaxAge >= 0 || deleted.Expires.IsZero() || !deleted.Expires.Before(time.Now()) {
				t.Fatal("logout did not expire the session cookie")
			}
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
	if w := servePanelRequest(h, r); w.Code != http.StatusUnauthorized {
		t.Fatalf("HTTPS session was accepted over HTTP: %d", w.Code)
	}

	r = httptest.NewRequest(http.MethodPost, routerOrigin+"/api/login", strings.NewReader(panelLoginJSON))
	r.Header.Set("Origin", routerOrigin)
	// Browsers do not send the remaining Secure cookie over plain HTTP.
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("Content-Type", "application/json")
	plainCookie := checkPanelCookie(t, servePanelRequest(h, r), false)
	if plainCookie.Name == secureCookie.Name {
		t.Fatal("a browser can reject HTTP sign-in when the Secure cookie has the same name")
	}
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
			if w.Code != tc.want || w.Header().Get("Set-Cookie") != "" {
				t.Fatalf("invalid request not rejected: %d %s", w.Code, w.Body)
			}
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
	if w := servePanelRequest(h, r); w.Code != http.StatusOK || d.applied == nil || d.applied.API.TokenFile != "/opt/etc/keenproxy/new-token" {
		t.Fatalf("session did not authorize management change: %d %s", w.Code, w.Body)
	}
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
					if !ok {
						t.Fatal("invalid journal stream response")
					}
				default:
					t.Fatal("journal stream did not open")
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
					if tc.trust {
						t.Fatal("logout closed the independently authorized stream")
					}
				default:
					if !tc.trust {
						t.Fatal("invalid session kept the stream open")
					}
				}
				cancel()
				<-closed
				if delivered := strings.Contains(w.Body.String(), "new journal entry"); delivered != tc.trust {
					t.Fatalf("journal delivery under the current authorization: %v", delivered)
				}
			})
		})
	}
}
