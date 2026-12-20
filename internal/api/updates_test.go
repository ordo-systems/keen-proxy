package api

import (
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/runtime/update"
	"github.com/stretchr/testify/require"
)

func TestUpdatePermissions(t *testing.T) {
	s, d := newServer()
	d.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
	h := s.Handler()
	for _, tc := range []struct {
		name, method, path, body, token, origin string
		want                                    int
	}{
		{"trusted status", "GET", "/api/updates", "", "", "", 200},
		{"trusted check", "POST", "/api/updates/check", "{}", "", "", 200},
		{"install requires token", "POST", "/api/updates/install", `{"target":"v0.4.0"}`, "", "", 403},
		{"preferences require token", "PUT", "/api/updates/preferences", `{"time":"04:00"}`, "", "", 403},
		{"blocks cross-origin install", "POST", "/api/updates/install", `{"target":"v0.4.0"}`, "secret", "http://evil.example", 403},
		{"demo cannot configure updates", "PUT", "/api/updates/preferences", `{"time":"04:00"}`, "secret", "", 409},
		{"invalid schedule is rejected", "PUT", "/api/updates/preferences", `{"time":7}`, "secret", "", 400},
		{"demo cannot install", "POST", "/api/updates/install", `{"target":"v0.4.0"}`, "secret", "", 409},
		{"migration requires token", "POST", "/api/updates/install", `{"target":"v0.4.0","migrate_to_package":true}`, "", "", 403},
		{"blocks cross-origin migration", "POST", "/api/updates/install", `{"target":"v0.4.0","migrate_to_package":true}`, "secret", "http://evil.example", 403},
		{"demo cannot migrate", "POST", "/api/updates/install", `{"target":"v0.4.0","migrate_to_package":true}`, "secret", "", 409},
		{"migration false preserves old behavior", "POST", "/api/updates/install", `{"target":"v0.4.0","migrate_to_package":false}`, "secret", "", 409},
		{"migration must be boolean", "POST", "/api/updates/install", `{"target":"v0.4.0","migrate_to_package":"true"}`, "secret", "", 400},
		{"migration cannot be null", "POST", "/api/updates/install", `{"target":"v0.4.0","migrate_to_package":null}`, "secret", "", 400},
		{"cannot migrate and roll back", "POST", "/api/updates/install", `{"target":"v0.4.0","migrate_to_package":true,"rollback":true}`, "secret", "", 400},
		{"cannot supply a package source", "POST", "/api/updates/install", `{"target":"v0.4.0","migrate_to_package":true,"url":"https://other.invalid/feed"}`, "secret", "", 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			r.Host = routerHost
			r.RemoteAddr = lan
			r.Header.Set("Content-Type", "application/json")
			if tc.token != "" {
				r.Header.Set("Authorization", "Bearer "+tc.token)
			}
			if tc.origin != "" {
				r.Header.Set("Origin", tc.origin)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			require.Equal(t, tc.want, w.Code, "body: %s", w.Body)
		})
	}
}

func TestUpdateErrorsDoNotExposeInstallerDetails(t *testing.T) {
	s, _ := newServer()
	w := httptest.NewRecorder()
	s.updateError(w, errors.New("private installer error"))
	require.Equal(t, 500, w.Code, "internal error was not safely reported: %s", w.Body)
	require.NotContains(t, w.Body.String(), "private installer error", "internal error was not safely reported")
	w = httptest.NewRecorder()
	s.updateError(w, update.ErrPreferences)
	require.Equal(t, 400, w.Code, "invalid preferences")
}
