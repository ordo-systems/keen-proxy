package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/domaincache"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
)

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
				if !slices.Equal(names, tc.names) || preview != tc.preview {
					t.Errorf("refresh arguments = %q, %t; want %q, %t", names, preview, tc.names, tc.preview)
				}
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
			if w.Code != tc.code {
				t.Fatalf("resolve status = %d, want %d: %s", w.Code, tc.code, w.Body)
			}
			if tc.names == nil && calls != 0 || tc.names != nil && calls != 1 {
				t.Fatalf("unexpected refresh calls = %d for status %d and names %q", calls, tc.code, tc.names)
			}
			if calls == 1 {
				deadline, ok := callCtx.Deadline()
				if !ok || deadline.Before(start.Add(30*time.Second)) || deadline.After(end.Add(30*time.Second)) {
					t.Errorf("refresh deadline = %v, want 30 seconds from admission", deadline)
				}
				var wantErr error
				if tc.canceled {
					wantErr = context.Canceled
				}
				if callErr != wantErr || callCtx.Err() != context.Canceled {
					t.Errorf("refresh context error during/after operation = %v/%v, want %v/canceled", callErr, callCtx.Err(), wantErr)
				}
			}
			if tc.message != "" {
				var got map[string]string
				if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || len(got) != 1 || got["error"] != tc.message {
					t.Fatalf("resolve response = %q, want only error %q", w.Body, tc.message)
				}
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
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || len(got.Records) != 1 {
				t.Fatalf("invalid resolve report: %s", w.Body)
			}
			if got.Records[0].Name != "a.test" || got.Records[0].Source != "resolved" {
				t.Fatalf("invalid resolve record: %+v", got.Records[0])
			}
			if tc.preview {
				if got.Application != "preview" || got.Conflicts == nil || len(got.Conflicts) != 0 ||
					got.Limited || got.WrittenAt != "0001-01-01T00:00:00Z" {
					t.Fatalf("invalid preview report: %s", w.Body)
				}
			} else if got.Application != "files_written_reload_pending" || !got.Limited ||
				got.WrittenAt != "2026-02-03T04:05:06Z" || len(got.Conflicts) != 1 ||
				!slices.Equal(got.Conflicts["a.test"], []string{"rule-a", "rule-b"}) {
				t.Fatalf("invalid applied report: %s", w.Body)
			}
		})
	}
}
