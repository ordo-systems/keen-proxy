package demo

import (
	"context"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
)

// DiagnosticChecks returns labeled synthetic results without making network requests.
func (d *Demo) DiagnosticChecks(_ context.Context, id string) (daemon.DiagnosticReport, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if demoConnectionIssue(d.cfg, id) != "" {
		return daemon.DiagnosticReport{Connection: id, Demo: true}, daemon.ErrDiagnosticConnection
	}
	return daemon.DiagnosticReport{Connection: id, Demo: true, Results: []daemon.DiagnosticResult{
		{Kind: "http", OK: true, Checked: time.Now(), Latency: 42},
		{Kind: "https", OK: true, Checked: time.Now(), Latency: 58},
		{Kind: "transfer", OK: true, Checked: time.Now(), Latency: 144, Bytes: 65536},
	}}, nil
}
