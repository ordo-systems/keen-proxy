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
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// diagnosticHTTPConfig only implements the ordinary config capability.
type diagnosticHTTPConfig struct {
	Daemon
	cfg   *model.Config
	reads int
}

func (d *diagnosticHTTPConfig) Config() *model.Config {
	d.reads++
	return d.cfg
}

// diagnosticHTTPFake supplies an optional, entirely in-memory diagnostic operation.
type diagnosticHTTPFake struct {
	*diagnosticHTTPConfig
	check func(context.Context, string) (daemon.DiagnosticReport, error)
}

func (d *diagnosticHTTPFake) DiagnosticChecks(ctx context.Context, id string) (daemon.DiagnosticReport, error) {
	return d.check(ctx, id)
}

func TestDiagnosticHTTPContractRegression(t *testing.T) {
	const valid = `{"connection":"relay"}`
	atLimit := valid + strings.Repeat(" ", 4096-len(valid))
	const invalid = "invalid diagnostic request"
	const unavailable = "connection check unavailable"
	for _, tc := range []struct {
		name, body, contentType, fetchSite string
		starting, unsupported, canceled    bool
		backendErr                         error
		code, configReads, checks          int
		message                            string
	}{
		{name: "cross_site", body: valid, contentType: "text/plain", fetchSite: "cross-site", code: 403, message: "cross-origin request denied"},
		{name: "non_json", body: valid, contentType: "text/plain", code: 415, message: "expected Content-Type: application/json"},
		{name: "malformed", body: `{"connection":`, code: 400, message: invalid},
		{name: "unknown_field", body: `{"connection":"relay","unexpected":true}`, code: 400, message: invalid},
		{name: "trailing_value", body: valid + `{}`, code: 400, message: invalid},
		{name: "over_byte_limit", body: atLimit + " ", code: 400, message: invalid},
		{name: "starting_before_capability", body: valid, starting: true, unsupported: true, code: 503, configReads: 1, message: "daemon is still starting"},
		{name: "unapplied_before_capability", body: `{"connection":"pending"}`, unsupported: true, code: 400, configReads: 1, message: "connection is not applied"},
		{name: "name_is_not_id", body: `{"connection":"display"}`, code: 400, configReads: 1, message: "connection is not applied"},
		{name: "unsupported", body: valid, unsupported: true, code: 501, configReads: 1, message: "diagnostic checks unavailable"},
		{name: "at_byte_limit", body: atLimit, code: 200, configReads: 1, checks: 1},
		{name: "parent_canceled", body: valid, canceled: true, backendErr: context.Canceled, code: 503, configReads: 1, checks: 1, message: unavailable},
		{name: "wrapped_unapplied", body: valid, backendErr: fmt.Errorf("synthetic backend detail: %w", daemon.ErrDiagnosticConnection), code: 400, configReads: 1, checks: 1, message: unavailable},
		{name: "lookalike_backend_error", body: valid, backendErr: errors.New("connection is not applied"), code: 503, configReads: 1, checks: 1, message: unavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := &diagnosticHTTPConfig{}
			if !tc.starting {
				config.cfg = &model.Config{Connections: []model.Connection{{ID: "other"}, {ID: "relay", Name: "display"}}}
			}
			var checkCtx context.Context
			var checkErr error
			var checkedID string
			var checks int
			fake := &diagnosticHTTPFake{diagnosticHTTPConfig: config, check: func(ctx context.Context, id string) (daemon.DiagnosticReport, error) {
				checks++
				checkCtx, checkErr, checkedID = ctx, ctx.Err(), id
				return daemon.DiagnosticReport{Connection: id, Results: []daemon.DiagnosticResult{
					{Kind: "transfer", OK: true, Checked: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Latency: 17, Bytes: 4096},
				}}, tc.backendErr
			}}
			s := &Server{D: fake}
			if tc.unsupported {
				s.D = config
			}
			req := httptest.NewRequest(http.MethodPost, "/api/diagnostics/check", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			if tc.contentType != "" {
				req.Header.Set("Content-Type", tc.contentType)
			}
			if tc.fetchSite != "" {
				req.Header.Set("Sec-Fetch-Site", tc.fetchSite)
			}
			if tc.canceled {
				parent, cancel := context.WithCancel(req.Context())
				cancel()
				req = req.WithContext(parent)
			}
			w := httptest.NewRecorder()
			start := time.Now()
			s.diagnosticCheck(w, req)
			end := time.Now()
			require.Equal(t, tc.code, w.Code, "diagnostic status: %s", w.Body)
			require.Equal(t, tc.configReads, config.reads, "config reads")
			require.Equal(t, tc.checks, checks, "diagnostic calls")
			if tc.checks != 0 {
				assert.Equal(t, "relay", checkedID, "checked connection")
				deadline, ok := checkCtx.Deadline()
				assert.True(t, ok, "diagnostic deadline missing")
				assert.False(t, deadline.Before(start.Add(25*time.Second)), "diagnostic deadline = %v, want 25 seconds from admission", deadline)
				assert.False(t, deadline.After(end.Add(25*time.Second)), "diagnostic deadline = %v, want 25 seconds from admission", deadline)
				if tc.canceled {
					assert.Equal(t, context.Canceled, checkErr, "diagnostic context error during operation")
				} else {
					assert.NoError(t, checkErr, "diagnostic context error during operation")
				}
				assert.Equal(t, context.Canceled, checkCtx.Err(), "diagnostic context error after operation")
			}
			if tc.message != "" {
				var got map[string]string
				require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got), "diagnostic response = %q", w.Body)
				require.Len(t, got, 1, "diagnostic response = %q, want only error %q", w.Body, tc.message)
				require.Equal(t, tc.message, got["error"], "diagnostic response = %q", w.Body)
				return
			}
			var got struct {
				Connection string `json:"connection"`
				Results    []struct {
					Kind    string `json:"kind"`
					OK      bool   `json:"ok"`
					Checked string `json:"checked"`
					Latency int    `json:"latency_ms"`
					Bytes   int    `json:"bytes"`
				} `json:"results"`
			}
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got), "invalid diagnostic report: %s", w.Body)
			require.Equal(t, "relay", got.Connection, "invalid diagnostic report: %s", w.Body)
			require.Len(t, got.Results, 1, "invalid diagnostic report: %s", w.Body)
			result := got.Results[0]
			require.Equal(t, "transfer", result.Kind, "invalid diagnostic result: %+v", result)
			require.True(t, result.OK, "invalid diagnostic result: %+v", result)
			require.Equal(t, "2026-01-02T03:04:05Z", result.Checked, "invalid diagnostic result: %+v", result)
			require.Equal(t, 17, result.Latency, "invalid diagnostic result: %+v", result)
			require.Equal(t, 4096, result.Bytes, "invalid diagnostic result: %+v", result)
		})
	}
}
