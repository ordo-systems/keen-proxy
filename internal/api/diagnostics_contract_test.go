package api

import (
	"context"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/demo"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/stretchr/testify/require"
)

// diagnosticContextProbe observes the RPC boundary without opening network connections.
type diagnosticContextProbe struct {
	*fakeDaemon
	deadline  bool
	remaining time.Duration
}

func (p *diagnosticContextProbe) DiagnosticChecks(ctx context.Context, id string) (daemon.DiagnosticReport, error) {
	deadline, ok := ctx.Deadline()
	p.deadline, p.remaining = ok, time.Until(deadline)
	return daemon.DiagnosticReport{Connection: id}, nil
}

func TestDiagnosticRPCProvidesUsableBoundedContext(t *testing.T) {
	s, fake := newServer()
	fake.cfg.Connections = []model.Connection{{ID: "one", Type: model.ConnLink}}
	probe := &diagnosticContextProbe{fakeDaemon: fake}
	s.D = probe
	w := do(t, s.Handler(), "POST", "/api/diagnostics/check", `{"connection":"one"}`, "secret", lan)
	require.Equal(t, 200, w.Code, "unusable diagnostic budget: deadline=%v remaining=%s", probe.deadline, probe.remaining)
	require.True(t, probe.deadline, "unusable diagnostic budget: remaining=%s", probe.remaining)
	require.Greater(t, probe.remaining, time.Second, "unusable diagnostic budget")
	require.LessOrEqual(t, probe.remaining, 25*time.Second, "unusable diagnostic budget")
}

func TestDemoDiagnosticResultsAreExplicitSyntheticSuccesses(t *testing.T) {
	d := demo.New(&model.Config{Connections: []model.Connection{{ID: "one"}}})
	report, err := d.DiagnosticChecks(context.Background(), "one")
	require.NoError(t, err, "invalid demo report: %+v", report)
	require.True(t, report.Demo, "invalid demo report: %+v", report)
	require.Equal(t, "one", report.Connection, "invalid demo report: %+v", report)
	require.Len(t, report.Results, 3, "invalid demo report: %+v", report)
	for i, kind := range []string{"http", "https", "transfer"} {
		r := report.Results[i]
		require.Equal(t, kind, r.Kind, "invalid synthetic %s result: %+v", kind, r)
		require.True(t, r.OK, "invalid synthetic %s result: %+v", kind, r)
		require.Empty(t, r.Error, "invalid synthetic %s result: %+v", kind, r)
		require.False(t, r.Checked.IsZero(), "invalid synthetic %s result: %+v", kind, r)
	}
	require.Equal(t, int64(65536), report.Results[2].Bytes, "demo transfer does not represent the advertised byte count")
}
