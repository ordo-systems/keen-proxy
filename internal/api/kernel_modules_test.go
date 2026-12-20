package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/stretchr/testify/require"
)

type moduleDiagnosticStub struct {
	*fakeDaemon
	loaded        string
	autoload      bool
	autoloadCalls int
}

func (s *moduleDiagnosticStub) KernelModuleDiagnostics(context.Context) kmods.KernelModules {
	guard := kmods.KernelModuleStatus{State: "unloaded", CanLoad: true}
	families := kmods.GuardFamilies{IPv4: "unregistered", IPv6: "not_required"}
	if s.loaded == "guard" {
		guard = kmods.KernelModuleStatus{State: "registered", Autoload: s.autoload, CanAutoload: !s.autoload}
		families.IPv4 = "registered"
	}
	return kmods.KernelModules{
		Guard:  kmods.GuardModuleStatus{KernelModuleStatus: guard, GuardFamilies: families},
		TProxy: kmods.KernelModuleStatus{State: "unknown"},
	}
}

func (s *moduleDiagnosticStub) LoadKernelModule(_ context.Context, feature string) error {
	s.loaded = feature
	return nil
}

func (s *moduleDiagnosticStub) SetKernelModuleAutoload(_ context.Context, feature string, enabled bool) error {
	s.autoloadCalls++
	if enabled && s.loaded != feature {
		return kmods.ErrModuleNotLoadable
	}
	s.autoload = enabled
	return nil
}

func TestFirmwareModuleAutoloadAction(t *testing.T) {
	const base = routerOrigin + "/api/diagnostics/kernel-modules/"
	s, fake := newServer()
	fake.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
	stub := &moduleDiagnosticStub{fakeDaemon: fake}
	s.D = stub
	h := s.Handler()
	request := func(feature, origin, token, body string, want int) kernelModuleResponse {
		t.Helper()
		r := httptest.NewRequest("PUT", base+feature+"/autoload", strings.NewReader(body))
		r.RemoteAddr = lan
		r.Header.Set("Origin", origin)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		require.Equal(t, want, w.Code, "%s %s: body %s", feature, body, w.Body)
		require.Equal(t, "no-store", w.Header().Get("Cache-Control"), "%s %s: body %s", feature, body, w.Body)
		require.Empty(t, w.Header().Get("Set-Cookie"), "%s %s: body %s", feature, body, w.Body)
		var got kernelModuleResponse
		if want == http.StatusOK {
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got), "invalid diagnostics: %s", w.Body)
		}
		return got
	}
	const origin = routerOrigin
	request("guard", origin, "", `{"enabled":true}`, http.StatusForbidden)
	request("guard", "http://other.example", "secret", `{"enabled":true}`, http.StatusForbidden)
	request("xt_socket", origin, "secret", `{"enabled":true}`, http.StatusNotFound)
	for _, body := range []string{`{}`, `{"enabled":null}`, `{"enabled":"true"}`, `{"enabled":true} false`} {
		request("guard", origin, "secret", body, http.StatusBadRequest)
	}
	require.Zero(t, stub.autoloadCalls, "unauthorized or malformed request reached daemon")
	request("guard", origin, "secret", `{"enabled":true}`, http.StatusConflict)
	stub.loaded = "guard"
	got := request("guard", origin, "secret", `{"enabled":true}`, http.StatusOK)
	require.True(t, got.Guard.Autoload, "enable changed panel session or routing: %+v", got)
	require.True(t, got.TokenRequired, "enable changed panel session or routing: %+v", got)
	require.Nil(t, fake.applied, "enable changed panel session or routing: %+v", got)
	got = request("guard", origin, "secret", `{"enabled":false}`, http.StatusOK)
	require.False(t, got.Guard.Autoload, "disable changed module registration: %+v", got)
	require.Equal(t, "registered", got.Guard.State, "disable changed module registration: %+v", got)
	require.True(t, got.Guard.CanAutoload, "disable changed module registration: %+v", got)
}

func TestFirmwareModuleActionRequiresTokenAndSameOrigin(t *testing.T) {
	const base = "/api/diagnostics/kernel-modules"
	s, fake := newServer()
	fake.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
	stub := &moduleDiagnosticStub{fakeDaemon: fake}
	s.D = stub
	h := s.Handler()
	w := do(t, h, "GET", base, "", "", lan)
	var got kernelModuleResponse
	require.Equal(t, http.StatusOK, w.Code, "read-only diagnostics: %s", w.Body)
	require.Equal(t, "no-store", w.Header().Get("Cache-Control"), "read-only diagnostics: %s", w.Body)
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got), "read-only diagnostics: %s", w.Body)
	require.True(t, got.Guard.CanLoad, "read-only diagnostics: %s", w.Body)
	require.True(t, got.TokenRequired, "read-only diagnostics: %s", w.Body)
	require.Equal(t, "unregistered", got.Guard.IPv4, "read-only diagnostics: %s", w.Body)
	require.Equal(t, "not_required", got.Guard.IPv6, "read-only diagnostics: %s", w.Body)
	cookie := loginPanelSession(t, h, routerOrigin)
	for _, tc := range []struct {
		path, origin string
		cookie       *http.Cookie
		want         int
	}{
		{"guard", routerOrigin, nil, http.StatusForbidden},
		{"guard", "https://other.example", cookie, http.StatusForbidden},
		{"xt_socket", routerOrigin, cookie, http.StatusNotFound},
	} {
		r := httptest.NewRequest("POST", routerOrigin+base+"/"+tc.path+"/load", nil)
		r.RemoteAddr = lan
		r.Header.Set("Origin", tc.origin)
		if tc.cookie != nil {
			r.AddCookie(tc.cookie)
		}
		w = httptest.NewRecorder()
		h.ServeHTTP(w, r)
		require.Equal(t, tc.want, w.Code, "%+v: loaded %q", tc, stub.loaded)
		require.Empty(t, stub.loaded, "%+v: status %d", tc, w.Code)
	}
	r := httptest.NewRequest("POST", routerOrigin+base+"/guard/load", nil)
	r.RemoteAddr = lan
	r.Header.Set("Origin", routerOrigin)
	r.AddCookie(cookie)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	got = kernelModuleResponse{}
	require.Equal(t, http.StatusOK, w.Code, "verified load: %s, loaded=%q", w.Body, stub.loaded)
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got), "verified load: %s, loaded=%q", w.Body, stub.loaded)
	require.Equal(t, "registered", got.Guard.State, "verified load: %s", w.Body)
	require.False(t, got.Guard.CanLoad, "verified load: %s", w.Body)
	require.False(t, got.TokenRequired, "verified load: %s", w.Body)
	require.Equal(t, "guard", stub.loaded)
	require.Nil(t, fake.applied)
}

func TestFirmwareModuleBearerDoesNotCreatePanelSession(t *testing.T) {
	const base = "/api/diagnostics/kernel-modules"
	s, fake := newServer()
	fake.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
	stub := &moduleDiagnosticStub{fakeDaemon: fake}
	s.D = stub
	h := s.Handler()
	for _, token := range []string{"wrong", "secret"} {
		r := httptest.NewRequest("POST", routerOrigin+base+"/guard/load", nil)
		r.RemoteAddr = lan
		r.Header.Set("Origin", routerOrigin)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if token == "wrong" {
			require.Equal(t, http.StatusForbidden, w.Code, "invalid token authorized load: %s", w.Body)
			require.Empty(t, stub.loaded, "invalid token authorized load: %s", w.Body)
			continue
		}
		var got kernelModuleResponse
		require.Equal(t, http.StatusOK, w.Code, "one-shot authorization leaked into the session: %s", w.Body)
		require.Empty(t, w.Header().Get("Set-Cookie"), "one-shot authorization leaked into the session: %s", w.Body)
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got), "one-shot authorization leaked into the session: %s", w.Body)
		require.True(t, got.TokenRequired, "one-shot authorization leaked into the session: %s", w.Body)
		require.Equal(t, "registered", got.Guard.State, "one-shot authorization leaked into the session: %s", w.Body)
	}
	w := do(t, h, "POST", "/api/updates/install", "", "", lan)
	require.Equal(t, http.StatusForbidden, w.Code, "trusted network alone authorized update install: %s", w.Body)
}

func TestSupportBundleKeepsOnlyKnownFirmwareModuleMetadata(t *testing.T) {
	alias := func(_, _ string) string { return "connection-1" }
	for _, action := range []string{daemon.FirmwareModuleLoadAction, daemon.FirmwareModuleAutoloadAction} {
		for _, target := range []string{"guard", "tproxy", "private-config"} {
			entry := journal.Entry{Action: action, Target: target, Result: "error", Details: "permission denied at private path"}
			safe := supportEntry(journal.Audit, entry, alias)
			want := target
			if target == "private-config" {
				want = ""
			}
			require.Equal(t, action, safe.Action, "incorrect sanitized event: %+v", safe)
			require.Equal(t, want, safe.Target, "incorrect sanitized event: %+v", safe)
			require.Equal(t, "error", safe.Result, "incorrect sanitized event: %+v", safe)
			require.Equal(t, "permission denied", safe.Details, "incorrect sanitized event: %+v", safe)
		}
	}
	entry := journal.Entry{Action: daemon.FirmwareModuleAutoloadAction, Target: "tproxy", Result: "ok", Details: "enabled=false (from 192.0.2.2)"}
	require.Equal(t, "enabled=false", supportEntry(journal.Audit, entry, alias).Details, "incorrect sanitized setting")
	entry = journal.Entry{Message: "firmware module autoload failed feature=tproxy err=permission denied at private path"}
	require.Equal(t, "firmware module autoload failed: permission denied", supportEntry(journal.System, entry, alias).Message, "incorrect sanitized system event")
}
