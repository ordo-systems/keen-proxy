package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/stretchr/testify/require"
)

const tproxyPath = "/api/diagnostics/tproxy"

type tproxyDiagnosticStub struct {
	*fakeDaemon
	result   daemon.TProxyDiagnostic
	calls    int
	retries  int
	retryErr error
}

func (s *tproxyDiagnosticStub) TProxyReadiness(context.Context) daemon.TProxyDiagnostic {
	s.calls++
	return s.result
}

func (s *tproxyDiagnosticStub) RetrySavedTProxy(context.Context) error {
	s.retries++
	if s.retryErr != nil {
		return s.retryErr
	}
	s.result.StartupBlocked = false
	return nil
}

func TestTProxyDiagnosticAuthenticatedAndFresh(t *testing.T) {
	s, fake := newServer()
	probe := &tproxyDiagnosticStub{fakeDaemon: fake, result: daemon.TProxyDiagnostic{
		TProxyReadiness: kmods.TProxyReadiness{State: kmods.TProxyUnavailable, Reason: "module_not_loaded"},
		StartupBlocked:  true,
	}}
	s.D = probe
	h := s.Handler()
	w := do(t, h, "GET", tproxyPath, "", "", lan)
	require.Equal(t, http.StatusUnauthorized, w.Code, "unauthenticated diagnostic")
	require.Zero(t, probe.calls, "unauthenticated diagnostic probe calls")
	w = do(t, h, "GET", tproxyPath, "", "secret", lan)
	require.Equal(t, http.StatusOK, w.Code, "unavailable diagnostic: %s", w.Body)
	require.Equal(t, "no-store", w.Header().Get("Cache-Control"), "unavailable diagnostic headers=%v", w.Header())
	require.Equal(t, `{"state":"unavailable","reason":"module_not_loaded","startup_blocked":true}`, strings.TrimSpace(w.Body.String()))
	probe.result.TProxyReadiness = kmods.TProxyReadiness{State: kmods.TProxyReady}
	w = do(t, h, "GET", tproxyPath, "", "secret", lan)
	require.Equal(t, http.StatusOK, w.Code, "retried diagnostic: %s", w.Body)
	require.Equal(t, `{"state":"ready","startup_blocked":true}`, strings.TrimSpace(w.Body.String()))
	require.Equal(t, 2, probe.calls)
	probe.result.StartupBlocked = false
	w = do(t, h, "GET", tproxyPath, "", "secret", lan)
	require.Equal(t, `{"state":"ready"}`, strings.TrimSpace(w.Body.String()))
}

func TestTProxyDiagnosticWithoutProbeIsInconclusive(t *testing.T) {
	s, _ := newServer()
	w := do(t, s.Handler(), "GET", tproxyPath, "", "secret", lan)
	require.Equal(t, http.StatusOK, w.Code, "diagnostic: %s", w.Body)
	require.Equal(t, `{"state":"unknown","reason":"probe_failed"}`, strings.TrimSpace(w.Body.String()))
}

func TestTProxyRetryUsesAuthenticatedSavedActivation(t *testing.T) {
	const path = tproxyPath + "/retry"
	s, fake := newServer()
	recovery := &tproxyDiagnosticStub{fakeDaemon: fake, result: daemon.TProxyDiagnostic{
		TProxyReadiness: kmods.TProxyReadiness{State: kmods.TProxyReady},
		StartupBlocked:  true,
	}}
	s.D = recovery
	h := s.Handler()
	w := do(t, h, "POST", path, "", "", lan)
	require.Equal(t, http.StatusUnauthorized, w.Code, "unauthenticated retry")
	require.Zero(t, recovery.retries, "unauthenticated retry attempts")
	recovery.retryErr = errors.New("activation failed")
	w = do(t, h, "POST", path, "", "secret", lan)
	require.Equal(t, http.StatusUnprocessableEntity, w.Code, "failed retry: %s", w.Body)
	require.Contains(t, w.Body.String(), recovery.retryErr.Error())
	require.Zero(t, recovery.calls, "failed retry probes")
	recovery.retryErr = nil
	w = do(t, h, "POST", path, `{"intercept":{"mode":"redirect"}}`, "secret", lan)
	require.Equal(t, http.StatusOK, w.Code, "successful retry: %s", w.Body)
	require.Equal(t, "no-store", w.Header().Get("Cache-Control"), "successful retry headers=%v", w.Header())
	require.Equal(t, `{"state":"ready"}`, strings.TrimSpace(w.Body.String()))
	require.Equal(t, 2, recovery.retries, "request bypassed the saved activation path")
	require.Nil(t, fake.applied, "request bypassed the saved activation path")
	recovery.retryErr = daemon.ErrStartupNotBlocked
	w = do(t, h, "POST", path, "", "secret", lan)
	require.Equal(t, http.StatusConflict, w.Code, "retry after activation: %s", w.Body)
}

func TestTProxyRetryRejectsCrossOriginFromTrustedNetwork(t *testing.T) {
	s, fake := newServer()
	fake.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
	recovery := &tproxyDiagnosticStub{fakeDaemon: fake, result: daemon.TProxyDiagnostic{StartupBlocked: true}}
	s.D = recovery
	h := s.Handler()
	for i, origin := range []string{"https://other.example", routerOrigin} {
		r := httptest.NewRequest("POST", routerOrigin+tproxyPath+"/retry", nil)
		r.RemoteAddr = lan
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		want := []int{http.StatusForbidden, http.StatusOK}[i]
		require.Equal(t, want, w.Code, "origin %q", origin)
		require.Equal(t, i, recovery.retries, "origin %q retry attempts", origin)
	}
}

func TestTProxyRetryOmitsRawEngineErrorsWithoutToken(t *testing.T) {
	const marker = "synthetic-tproxy-secret-marker"
	s, fake := newServer()
	fake.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
	recovery := &tproxyDiagnosticStub{
		fakeDaemon: fake,
		result:     daemon.TProxyDiagnostic{StartupBlocked: true},
		retryErr:   fmt.Errorf("%w: create sing-box: initialize outbound: parse file: %s", daemon.ErrEngineApply, marker),
	}
	s.D = recovery
	h := s.Handler()

	send := func(token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, routerOrigin+tproxyPath+"/retry", nil)
		r.RemoteAddr = lan
		r.Header.Set("Origin", routerOrigin)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	w := send("")
	require.Equal(t, http.StatusUnprocessableEntity, w.Code, "tokenless retry: %s", w.Body)
	require.NotContains(t, w.Body.String(), marker, "tokenless retry leaked marker")
	require.Contains(t, w.Body.String(), "configuration could not be applied")

	w = send("secret")
	require.Equal(t, http.StatusUnprocessableEntity, w.Code, "authenticated retry: %s", w.Body)
	require.Contains(t, w.Body.String(), marker)

	recovery.retryErr = daemon.ErrStartupNotBlocked
	w = send("")
	require.Equal(t, http.StatusConflict, w.Code, "tokenless retry conflict: %s", w.Body)
	require.Contains(t, w.Body.String(), daemon.ErrStartupNotBlocked.Error())

	// Fixed recovery reasons tell a tokenless user what to do next.
	for _, reason := range []string{
		"TPROXY interception is unavailable (module missing)",
		"saved configuration is not confirmed; apply the draft again or restart to load the saved configuration",
		"saved configuration may have changed during a failed activation; apply a configuration to recover",
	} {
		recovery.retryErr = errors.New(reason)
		w = send("")
		require.Equal(t, http.StatusUnprocessableEntity, w.Code, "tokenless retry hid %q: %s", reason, w.Body)
		require.Contains(t, w.Body.String(), reason)
	}
}
