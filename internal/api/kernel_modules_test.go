package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/ordo-systems/keen-proxy/internal/runtime/update"
	"github.com/stretchr/testify/assert"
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

// kernelModuleResponseFake supplies only in-memory mutation results and diagnostics.
type kernelModuleResponseFake struct {
	*fakeDaemon
	result error
	events []string
}

func (d *kernelModuleResponseFake) LoadKernelModule(_ context.Context, feature string) error {
	d.events = append(d.events, "load:"+feature)
	return d.result
}

func (d *kernelModuleResponseFake) SetKernelModuleAutoload(_ context.Context, feature string, enabled bool) error {
	d.events = append(d.events, fmt.Sprintf("autoload:%s:%t", feature, enabled))
	return d.result
}

func (d *kernelModuleResponseFake) KernelModuleDiagnostics(context.Context) kmods.KernelModules {
	d.events = append(d.events, "diagnostics")
	return kmods.KernelModules{
		Guard: kmods.GuardModuleStatus{
			KernelModuleStatus: kmods.KernelModuleStatus{State: "registered", CanAutoload: true, FirmwarePresent: true},
			GuardFamilies:      kmods.GuardFamilies{IPv4: "registered", IPv6: "not_required"},
		},
		TProxy: kmods.KernelModuleStatus{State: "registered", CanAutoload: true},
	}
}

func TestKernelModuleMutationResponses(t *testing.T) {
	const origin = "http://panel.test"
	const token = "synthetic-panel-test-token"
	const invalid = `{"enabled":`
	const disabled = `{"enabled":false}`
	const eligibility = "firmware module is not available to load"
	const ready = `{"guard":{"state":"registered","can_autoload":true,"firmware_present":true,"ipv4":"registered","ipv6":"not_required"},"tproxy":{"state":"registered","can_autoload":true},"token_required":true}`
	wrappedRefusal := fmt.Errorf("%w: synthetic refusal", kmods.ErrModuleNotLoadable)
	cases := []struct {
		name, method, path, body string
		noToken, crossOrigin     bool
		noCapability             bool
		result                   error
		code                     int
		message                  string
		events                   []string
	}{
		{name: "token before origin", method: http.MethodPut, path: "unlisted/autoload", body: invalid, noToken: true, crossOrigin: true, code: http.StatusForbidden, message: "panel token required to change firmware module settings"},
		{name: "origin before feature", method: http.MethodPut, path: "unlisted/autoload", body: invalid, crossOrigin: true, code: http.StatusForbidden, message: "cross-origin firmware module action denied"},
		{name: "feature before capability", method: http.MethodPut, path: "unlisted/autoload", body: invalid, noCapability: true, code: http.StatusNotFound, message: "unknown kernel feature"},
		{name: "capability before body", method: http.MethodPut, path: "guard/autoload", body: invalid, noCapability: true, code: http.StatusConflict, message: eligibility},
		{name: "valid JSON over size limit", method: http.MethodPut, path: "guard/autoload", body: disabled + strings.Repeat(" ", 257-len(disabled)), code: http.StatusBadRequest, message: "expected a JSON boolean in the enabled field"},
		{name: "disable at size limit then diagnostics", method: http.MethodPut, path: "guard/autoload", body: disabled + strings.Repeat(" ", 256-len(disabled)), code: http.StatusOK, events: []string{"autoload:guard:false", "diagnostics"}},
		{name: "load then diagnostics", method: http.MethodPost, path: "tproxy/load", code: http.StatusOK, events: []string{"load:tproxy", "diagnostics"}},
		{name: "busy before module refusal", method: http.MethodPost, path: "guard/load", result: errors.Join(wrappedRefusal, update.ErrBusy), code: http.StatusConflict, message: "wait for the managed update to finish before changing firmware module settings", events: []string{"load:guard"}},
		{name: "wrapped module refusal", method: http.MethodPut, path: "tproxy/autoload", body: `{"enabled":true}`, result: wrappedRefusal, code: http.StatusConflict, message: eligibility + ": synthetic refusal", events: []string{"autoload:tproxy:true"}},
		{name: "other failure", method: http.MethodPost, path: "tproxy/load", result: errors.New("synthetic backend failure"), code: http.StatusUnprocessableEntity, message: "synthetic backend failure", events: []string{"load:tproxy"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := &kernelModuleResponseFake{fakeDaemon: &fakeDaemon{}, result: tc.result}
			// A nil update manager keeps the request on the fake, with no updater transaction.
			s := &Server{D: d, Token: token}
			if tc.noCapability {
				s.D = d.fakeDaemon
			}
			r := httptest.NewRequest(tc.method, origin+"/api/diagnostics/kernel-modules/"+tc.path, strings.NewReader(tc.body))
			r.RemoteAddr = "127.0.0.1:12345"
			r.Header.Set("Origin", origin)
			if tc.body != "" {
				r.Header.Set("Content-Type", "application/json")
			}
			if tc.crossOrigin {
				r.Header.Set("Origin", "http://other.test")
			}
			if !tc.noToken {
				r.Header.Set("Authorization", "Bearer "+token)
			}
			w := httptest.NewRecorder()
			s.Handler().ServeHTTP(w, r)
			assert.Equal(t, tc.code, w.Code, "response headers %v, body %s", w.Header(), w.Body)
			assert.Equal(t, "no-store", w.Header().Get("Cache-Control"), "response headers %v, body %s", w.Header(), w.Body)
			assert.Empty(t, w.Header().Get("Set-Cookie"), "response headers %v, body %s", w.Header(), w.Body)
			wantBody := ready
			if tc.message != "" {
				wantBody = fmt.Sprintf(`{"error":%q}`, tc.message)
			}
			var got, want any
			require.NoError(t, json.Unmarshal([]byte(wantBody), &want), "invalid response fixture")
			if assert.NoError(t, json.Unmarshal(w.Body.Bytes(), &got), "body = %s", w.Body) {
				assert.Equal(t, want, got, "body = %s, want %s", w.Body, wantBody)
			}
			assert.Equal(t, tc.events, d.events, "backend events")
		})
	}
}
