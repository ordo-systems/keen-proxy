package daemon

import (
	"context"
	"slices"

	"github.com/ordo-systems/keen-proxy/internal/runtime/diagnostics"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

// DiagnosticResult reports one connectivity or transfer check with elapsed milliseconds.
type DiagnosticResult = diagnostics.Result

// DiagnosticReport groups checks performed through one applied connection profile.
type DiagnosticReport = diagnostics.Report

// ErrDiagnosticConnection means the requested profile is absent from applied runtime state.
var ErrDiagnosticConnection = diagnostics.ErrConnection

var defaultDiagnostics = diagnostics.NewRunner(diagnostics.DefaultConcurrency)

// DiagnosticChecks dials the actual profile, never its failover selector, and
// does not update periodic health, configuration or route selection.
func (d *Daemon) DiagnosticChecks(ctx context.Context, id string) (DiagnosticReport, error) {
	cfg := d.Config()
	if cfg == nil || !slices.ContainsFunc(cfg.Connections, func(c model.Connection) bool { return c.ID == id && !c.Disabled }) {
		return DiagnosticReport{Connection: id}, ErrDiagnosticConnection
	}
	return defaultDiagnostics.Run(ctx, id, func() (context.Context, diagnostics.ProfileDial, bool) {
		out, engineContext, ok := d.eng.Outbound(id)
		if !ok {
			return nil, nil, false
		}
		return engineContext, out.DialContext, true
	})
}
