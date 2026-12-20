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

	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
	"github.com/ordo-systems/keen-proxy/internal/runtime/update"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
