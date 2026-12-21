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

	"github.com/ordo-systems/keen-proxy/internal/domain/domaincache"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func (f *fakeDaemon) Domains() daemon.DomainStatus { return daemon.DomainStatus{} }
func (f *fakeDaemon) RefreshDomains(ctx context.Context, names []string, preview bool) (daemon.DomainStatus, error) {
	return daemon.DomainStatus{}, nil
}
func TestDomainEndpoints(t *testing.T) {
	s, _ := newServer()
	h := s.Handler()
	for _, p := range []string{"/api/domains", "/api/domains/resolve"} {
		method := "GET"
		if p != "/api/domains" {
			method = "POST"
		}
		require.Equal(t, http.StatusUnauthorized, do(t, h, method, p, `{"names":["example.com"]}`, "", lan).Code, "no auth %s", p)
	}
	w := do(t, h, "GET", "/api/domains", "", "secret", lan)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	for _, body := range []string{`{}`, `{"names":["203.0.113.1"]}`, `{"names":["a.test"],"unknown":true}`} {
		w := do(t, h, "POST", "/api/domains/resolve", body, "secret", lan)
		require.Equal(t, http.StatusBadRequest, w.Code, body)
	}
	w = do(t, h, "POST", "/api/domains/resolve", `{"names":["example.com"],"preview":true}`, "secret", lan)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
}

type domainResolutionHTTPFake struct {
	Daemon
	refresh func(context.Context, []string, bool) (daemon.DomainStatus, error)
}

func (d *domainResolutionHTTPFake) RefreshDomains(ctx context.Context, names []string, preview bool) (daemon.DomainStatus, error) {
	return d.refresh(ctx, names, preview)
}

func TestDomainResolutionHTTPContractRegression(t *testing.T) {
	const valid = `{"names":["a.test"]}`
	atLimit := valid + strings.Repeat(" ", (32<<10)-len(valid))
	names := make([]string, 100)
	for i := range names {
		names[i] = fmt.Sprintf("record-%d.test", i)
	}
	maxBody := `{"names":["` + strings.Join(names, `","`) + `"]}`
	overCount := `{"names":["` + strings.Join(names, `","`) + `","over.test"]}`
	const countError = "between 1 and 100 domains required"
	const namesError = "domain required, not an IP or subnet"
	for _, tc := range []struct {
		name, body, contentType string
		names                   []string
		preview, canceled       bool
		backendErr              error
		code                    int
		message                 string
	}{
		{name: "non_json", body: valid, contentType: "text/plain", code: 415, message: "expected Content-Type: application/json"},
		{name: "malformed", body: `{"names":`, code: 400, message: "invalid DNS request"},
		{name: "unknown_field", body: `{"names":["a.test"],"unexpected":true}`, code: 400, message: "invalid DNS request"},
		{name: "trailing_value", body: valid + ` {}`, code: 400, message: "unexpected trailing data"},
		{name: "over_byte_limit", body: atLimit + " ", code: 400, message: "unexpected trailing data"},
		{name: "empty_names", body: `{"names":[]}`, code: 400, message: countError},
		{name: "over_name_limit", body: overCount, code: 400, message: countError},
		{name: "invalid_entry_after_valid", body: `{"names":["a.test"," "]}`, code: 400, message: namesError},
		{name: "ip_address", body: `{"names":["2001:db8::4"]}`, code: 400, message: namesError},
		{name: "subnet_after_valid", body: `{"names":["a.test","192.0.2.0/24"]}`, code: 400, message: namesError},
		{name: "at_byte_limit", body: atLimit, names: []string{"a.test"}, code: 200},
		{name: "at_name_limit", body: maxBody, names: names, code: 200},
		{name: "preview_keeps_names_and_order", body: `{"names":["B.TEST. # comment","*.a.test","B.TEST. # comment"],"preview":true}`,
			names: []string{"B.TEST. # comment", "*.a.test", "B.TEST. # comment"}, preview: true, code: 200},
		{name: "backend_error", body: valid, names: []string{"a.test"}, backendErr: errors.New("synthetic refresh failure"), code: 400, message: "synthetic refresh failure"},
		{name: "parent_canceled", body: valid, names: []string{"a.test"}, canceled: true, backendErr: context.Canceled, code: 400, message: "context canceled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls int
			var callCtx context.Context
			var callErr error
			fake := &domainResolutionHTTPFake{refresh: func(ctx context.Context, names []string, preview bool) (daemon.DomainStatus, error) {
				calls++
				callCtx, callErr = ctx, ctx.Err()
				assert.Equal(t, tc.names, names, "refresh names")
				assert.Equal(t, tc.preview, preview, "refresh preview")
				if tc.backendErr != nil {
					return daemon.DomainStatus{}, tc.backendErr
				}
				records := []domaincache.Record{{Name: "a.test", Source: "resolved"}}
				if preview {
					return daemon.DomainStatus{Records: records, Conflicts: map[string][]string{}, Application: "preview"}, nil
				}
				return daemon.DomainStatus{
					Records:     records,
					Conflicts:   map[string][]string{"a.test": {"rule-a", "rule-b"}},
					Limited:     true,
					WrittenAt:   time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC),
					Application: "files_written_reload_pending",
				}, nil
			}}
			s := &Server{D: fake}
			req := httptest.NewRequest(http.MethodPost, "/api/domains/resolve", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			if tc.contentType != "" {
				req.Header.Set("Content-Type", tc.contentType)
			}
			if tc.canceled {
				parent, cancel := context.WithCancel(req.Context())
				cancel()
				req = req.WithContext(parent)
			}
			w := httptest.NewRecorder()
			start := time.Now()
			s.resolveDomains(w, req)
			end := time.Now()
			require.Equal(t, tc.code, w.Code, "resolve body: %s", w.Body)
			wantCalls := 1
			if tc.names == nil {
				wantCalls = 0
			}
			require.Equal(t, wantCalls, calls, "refresh calls for status %d and names %q", tc.code, tc.names)
			if calls == 1 {
				deadline, ok := callCtx.Deadline()
				if assert.True(t, ok, "refresh deadline missing") {
					assert.False(t, deadline.Before(start.Add(30*time.Second)), "refresh deadline = %v, want 30 seconds from admission", deadline)
					assert.False(t, deadline.After(end.Add(30*time.Second)), "refresh deadline = %v, want 30 seconds from admission", deadline)
				}
				if tc.canceled {
					assert.Same(t, context.Canceled, callErr, "refresh context error during operation")
				} else {
					assert.NoError(t, callErr, "refresh context error during operation")
				}
				assert.Same(t, context.Canceled, callCtx.Err(), "refresh context error after operation")
			}
			if tc.message != "" {
				var got map[string]string
				require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got), "resolve response = %q", w.Body)
				require.Equal(t, map[string]string{"error": tc.message}, got, "resolve response = %q", w.Body)
				return
			}
			var got struct {
				Records []struct {
					Name   string `json:"name"`
					Source string `json:"source"`
				} `json:"records"`
				Conflicts   map[string][]string `json:"conflicts"`
				Limited     bool                `json:"limited"`
				WrittenAt   string              `json:"written_at"`
				Application string              `json:"application"`
			}
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got), "invalid resolve report: %s", w.Body)
			require.Len(t, got.Records, 1, "invalid resolve report: %s", w.Body)
			require.Equal(t, "a.test", got.Records[0].Name, "invalid resolve record: %+v", got.Records[0])
			require.Equal(t, "resolved", got.Records[0].Source, "invalid resolve record: %+v", got.Records[0])
			if tc.preview {
				require.Equal(t, "preview", got.Application, "invalid preview report: %s", w.Body)
				require.NotNil(t, got.Conflicts, "invalid preview report: %s", w.Body)
				require.Empty(t, got.Conflicts, "invalid preview report: %s", w.Body)
				require.False(t, got.Limited, "invalid preview report: %s", w.Body)
				require.Equal(t, "0001-01-01T00:00:00Z", got.WrittenAt, "invalid preview report: %s", w.Body)
			} else {
				require.Equal(t, "files_written_reload_pending", got.Application, "invalid applied report: %s", w.Body)
				require.True(t, got.Limited, "invalid applied report: %s", w.Body)
				require.Equal(t, "2026-02-03T04:05:06Z", got.WrittenAt, "invalid applied report: %s", w.Body)
				require.Equal(t, map[string][]string{"a.test": {"rule-a", "rule-b"}}, got.Conflicts, "invalid applied report: %s", w.Body)
			}
		})
	}
}
