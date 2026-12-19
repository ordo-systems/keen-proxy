package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEntwarePackagesGETAndDemoContract(t *testing.T) {
	const path = "/api/diagnostics/entware-packages"
	s, cfg := newDemoHTTP()
	cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
	h := s.Handler()

	// Trusted network without session cookie: token_required is true, non-applicable with empty arrays.
	w := do(t, h, "GET", path, "", "", lan)
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("GET demo: %d %s (Cache-Control=%q)", w.Code, w.Body, w.Header().Get("Cache-Control"))
	}
	if !strings.Contains(w.Body.String(), `"packages":[]`) || !strings.Contains(w.Body.String(), `"config_issues":[]`) {
		t.Fatalf("expected non-null empty arrays in JSON, got %s", w.Body)
	}
	var got entwarePackagesResponse
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode response: %v: %s", err, w.Body)
	}
	if got.Applicable || got.Ready || got.CanInstall || got.OpkgAvailable || !got.TokenRequired || len(got.Packages) != 0 || len(got.ConfigIssues) != 0 {
		t.Fatalf("unexpected demo GET response: %+v", got)
	}

	// With panel session cookie: token_required is false.
	cookie := loginPanelSession(t, h, routerOrigin)
	r := httptest.NewRequest("GET", routerOrigin+path, nil)
	r.RemoteAddr = lan
	r.AddCookie(cookie)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("GET with session: %d %s", w.Code, w.Body)
	}
	got = entwarePackagesResponse{}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got.TokenRequired {
		t.Fatalf("expected token_required=false with session cookie: %+v (%v)", got, err)
	}

	// Demo POST with valid token and same-origin returns 409 because Updates is nil.
	r = httptest.NewRequest("POST", routerOrigin+path+"/install", nil)
	r.RemoteAddr = lan
	r.Header.Set("Origin", routerOrigin)
	r.Header.Set("Authorization", "Bearer secret")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusConflict || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Set-Cookie") != "" {
		t.Fatalf("POST demo: got %d %s, want 409", w.Code, w.Body)
	}
}

func TestEntwarePackagesInstallRequiresTokenAndSameOrigin(t *testing.T) {
	const installPath = "/api/diagnostics/entware-packages/install"
	s, fake := newServer()
	fake.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
	h := s.Handler()
	cookie := loginPanelSession(t, h, routerOrigin)

	for _, tc := range []struct {
		name   string
		origin string
		token  string
		cookie *http.Cookie
		want   int
	}{
		{name: "trusted net without token", origin: routerOrigin, want: http.StatusForbidden},
		{name: "wrong bearer token", origin: routerOrigin, token: "wrong", want: http.StatusForbidden},
		{name: "cross-origin with bearer", origin: "http://other.example", token: "secret", want: http.StatusForbidden},
		{name: "cross-origin with cookie", origin: "https://other.example", cookie: cookie, want: http.StatusForbidden},
		{name: "valid bearer but nil updates", origin: routerOrigin, token: "secret", want: http.StatusConflict},
		{name: "valid cookie but nil updates", origin: routerOrigin, cookie: cookie, want: http.StatusConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", routerOrigin+installPath, nil)
			r.RemoteAddr = lan
			r.Header.Set("Origin", tc.origin)
			if tc.token != "" {
				r.Header.Set("Authorization", "Bearer "+tc.token)
			}
			if tc.cookie != nil {
				r.AddCookie(tc.cookie)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.want || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Set-Cookie") != "" {
				t.Fatalf("got %d %s, want %d", w.Code, w.Body, tc.want)
			}
		})
	}
}
