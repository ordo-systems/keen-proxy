package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestEntwarePackagesGETAndDemoContract(t *testing.T) {
	const path = "/api/diagnostics/entware-packages"
	s, cfg := newDemoHTTP()
	cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
	h := s.Handler()

	// Trusted network without session cookie: token_required is true, non-applicable with empty arrays.
	w := do(t, h, "GET", path, "", "", lan)
	require.Equal(t, http.StatusOK, w.Code, "GET demo: %s", w.Body)
	require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	require.Contains(t, w.Body.String(), `"packages":[]`, "expected non-null empty arrays in JSON")
	require.Contains(t, w.Body.String(), `"config_issues":[]`, "expected non-null empty arrays in JSON")
	var got entwarePackagesResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got), "decode response: %s", w.Body)
	require.False(t, got.Applicable, "unexpected demo GET response: %+v", got)
	require.False(t, got.Ready, "unexpected demo GET response: %+v", got)
	require.False(t, got.CanInstall, "unexpected demo GET response: %+v", got)
	require.False(t, got.OpkgAvailable, "unexpected demo GET response: %+v", got)
	require.True(t, got.TokenRequired, "unexpected demo GET response: %+v", got)
	require.Empty(t, got.Packages, "unexpected demo GET response: %+v", got)
	require.Empty(t, got.ConfigIssues, "unexpected demo GET response: %+v", got)

	// With panel session cookie: token_required is false.
	cookie := loginPanelSession(t, h, routerOrigin)
	r := httptest.NewRequest("GET", routerOrigin+path, nil)
	r.RemoteAddr = lan
	r.AddCookie(cookie)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	require.Equal(t, http.StatusOK, w.Code, "GET with session: %s", w.Body)
	require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	got = entwarePackagesResponse{}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
	require.False(t, got.TokenRequired, "expected token_required=false with session cookie: %+v", got)

	// Demo POST with valid token and same-origin returns 409 because Updates is nil.
	r = httptest.NewRequest("POST", routerOrigin+path+"/install", nil)
	r.RemoteAddr = lan
	r.Header.Set("Origin", routerOrigin)
	r.Header.Set("Authorization", "Bearer secret")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	require.Equal(t, http.StatusConflict, w.Code, "POST demo: %s", w.Body)
	require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	require.Empty(t, w.Header().Get("Set-Cookie"))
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
			require.Equal(t, tc.want, w.Code, "body: %s", w.Body)
			require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
			require.Empty(t, w.Header().Get("Set-Cookie"))
		})
	}
}
