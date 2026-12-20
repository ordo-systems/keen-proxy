package api

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/demo"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/stretchr/testify/require"
)

func TestDiagnosticEndpointAuthAndUnknownConnection(t *testing.T) {
	s, _ := newServer()
	h := s.Handler()
	require.Equal(t, 401, do(t, h, "POST", "/api/diagnostics/check", `{"connection":"unknown"}`, "", lan).Code)
	w := do(t, h, "POST", "/api/diagnostics/check", `{"connection":"unknown"}`, "secret", lan)
	require.Equal(t, 400, w.Code, "%s", w.Body.String())
	require.Equal(t, 400, do(t, h, "POST", "/api/diagnostics/check", strings.Repeat("x", 5000), "secret", lan).Code)
}

func TestDiagnosticEndpointWhileStarting(t *testing.T) {
	s, fake := newServer()
	fake.cfg = nil
	w := do(t, s.Handler(), "POST", "/api/diagnostics/check", `{"connection":"one"}`, "secret", lan)
	require.Equal(t, 503, w.Code, "%s", w.Body.String())
	require.Contains(t, w.Body.String(), daemon.ErrConfigStarting.Error())
}

func TestDiagnosticEndpointDemoSuccessAndUnavailableCapability(t *testing.T) {
	s, fake := newServer()
	fake.cfg.Connections = []model.Connection{{ID: "one", Name: "One", Type: model.ConnLink}}
	w := do(t, s.Handler(), "POST", "/api/diagnostics/check", `{"connection":"one"}`, "secret", lan)
	require.Equal(t, 501, w.Code, "%s", w.Body.String())
	s.D = demo.New(fake.cfg)
	w = do(t, s.Handler(), "POST", "/api/diagnostics/check", `{"connection":"one"}`, "secret", lan)
	require.Equal(t, 200, w.Code, "%s", w.Body.String())
	var report daemon.DiagnosticReport
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &report))
	require.True(t, report.Demo, "bad report: %+v", report)
	require.Equal(t, "one", report.Connection, "bad report: %+v", report)
	require.Len(t, report.Results, 3, "bad report: %+v", report)
	for _, body := range []string{`{"connection":"one","url":"https://private.test"}`, `{"connection":"one"}{}`} {
		require.Equal(t, 400, do(t, s.Handler(), "POST", "/api/diagnostics/check", body, "secret", lan).Code, "accepted unexpected request")
	}
}
