package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

// dnsCheckConfigDaemon supplies an unchanged in-memory configuration and no probe.
type dnsCheckConfigDaemon struct{ Daemon }

func (dnsCheckConfigDaemon) Config() *model.Config {
	cfg := &model.Config{}
	cfg.Defaults()
	return cfg
}

type dnsCheckResponseDaemon struct {
	dnsCheckConfigDaemon
	result daemon.DNSCheck
	err    error
}

func (d dnsCheckResponseDaemon) CheckDNS(context.Context, *model.Config) (daemon.DNSCheck, error) {
	return d.result, d.err
}

func TestDNSCheckResponseRegression(t *testing.T) {
	for _, tc := range []struct {
		name    string
		request string
		backend Daemon
		status  int
		want    string
	}{
		{
			name: "probe_result", request: `{}`,
			backend: dnsCheckResponseDaemon{result: daemon.DNSCheck{RCode: 3, Latency: 27, Route: "direct"}},
			status:  http.StatusOK,
			want:    `{"rcode":3,"latency_ms":27,"route":"direct"}`,
		},
		{
			name: "probe_reported_failure", request: `{}`,
			backend: dnsCheckResponseDaemon{result: daemon.DNSCheck{RCode: 2, Latency: 41, Route: "system-fallback", Error: "SERVFAIL"}},
			status:  http.StatusOK,
			want:    `{"rcode":2,"latency_ms":41,"route":"system-fallback","error":"SERVFAIL"}`,
		},
		{
			name: "probe_error", request: `{}`,
			backend: dnsCheckResponseDaemon{err: errors.New("fixture probe could not be prepared")},
			status:  http.StatusBadRequest,
			want:    `{"error":"fixture probe could not be prepared"}`,
		},
		{
			name: "no_probe_implementation", request: `{}`, backend: dnsCheckConfigDaemon{},
			status: http.StatusOK,
			want:   `{"rcode":0,"latency_ms":0,"route":"demo","demo":true,"error":"Demo: network requests are disabled"}`,
		},
		{
			name: "unsupported_config_version", request: `{"schema_version":2}`, backend: dnsCheckConfigDaemon{},
			status: http.StatusBadRequest,
			want:   `{"error":"invalid configuration:\n  schema_version: version 1 is supported, got 2"}`,
		},
		{
			name: "unknown_config_field", request: `{"fixture_field":true}`, backend: dnsCheckConfigDaemon{},
			status: http.StatusBadRequest,
			want:   `{"error":"json: unknown field \"fixture_field\""}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := Server{D: tc.backend}
			r := httptest.NewRequest(http.MethodPost, "/api/dns/check", strings.NewReader(tc.request))
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			s.checkDNS(w, r)

			var got, want any
			if err := json.Unmarshal([]byte(tc.want), &want); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != tc.status || !reflect.DeepEqual(got, want) {
				t.Fatalf("DNS check = status %d, body %s (decode: %v); want status %d, body %s", w.Code, w.Body, err, tc.status, tc.want)
			}
		})
	}
}
