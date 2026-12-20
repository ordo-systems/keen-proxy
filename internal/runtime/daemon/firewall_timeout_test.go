package daemon

import (
	"context"
	"errors"
	"os/exec"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
)

// deadlineRunner records the deadline of every firewall command context and
// reports owned entry jumps as already absent so Detach terminates.
type deadlineRunner struct {
	deadlines []time.Time
}

func (r *deadlineRunner) Run(ctx context.Context, _ string, _ string, args ...string) error {
	if deadline, ok := ctx.Deadline(); ok {
		r.deadlines = append(r.deadlines, deadline)
	}
	if len(args) > 3 && args[3] == "-D" {
		return &exec.ExitError{Stderr: []byte("iptables: Bad rule (does a matching rule exist in that chain?).")}
	}
	return nil
}

func budgetDaemon(t *testing.T) (*Daemon, *deadlineRunner) {
	t.Helper()
	runner := &deadlineRunner{}
	d := New(Options{Firewall: &netfilter.Firewall{Run: runner, IPTables: "iptables", Restore: "iptables-restore"}})
	d.plan = netfilter.Plan{Mode: model.InterceptTProxy}
	d.planOn = true
	return d, runner
}

func assertDeadlineWithin(t *testing.T, deadlines []time.Time, started time.Time, min, max time.Duration) {
	t.Helper()
	require.NotEmpty(t, deadlines, "no firewall commands ran")
	for _, deadline := range deadlines {
		remaining := deadline.Sub(started)
		require.GreaterOrEqual(t, remaining, min, "firewall command deadline %v outside [%v, %v]", remaining, min, max)
		require.LessOrEqual(t, remaining, max, "firewall command deadline %v outside [%v, %v]", remaining, min, max)
	}
}

// TestRemoveFirewallUsesShutdownBudget keeps the previous 10s full Remove
// budget so shutdown cannot strand redirects into a dead DNS listener or engine.
func TestRemoveFirewallUsesShutdownBudget(t *testing.T) {
	d, runner := budgetDaemon(t)
	started := time.Now()
	require.NoError(t, d.removeFirewall(), "removeFirewall")
	assertDeadlineWithin(t, runner.deadlines, started, 9*time.Second, 11*time.Second)
	require.False(t, d.planOn, "removeFirewall left planOn set")
	require.False(t, d.planPending, "removeFirewall left planPending set")
	require.False(t, d.planDetachPending, "removeFirewall left planDetachPending set")
}

// TestDetachFirewallKeepsWatchdogBudget pins the short watchdog/apply budget so
// a stuck detach cannot stall a live reconciliation.
func TestDetachFirewallKeepsWatchdogBudget(t *testing.T) {
	d, runner := budgetDaemon(t)
	started := time.Now()
	require.NoError(t, d.detachFirewallLocked(context.Background(), firewallDetachTimeout), "detachFirewallLocked")
	assertDeadlineWithin(t, runner.deadlines, started, 500*time.Millisecond, 2*time.Second)
}

// TestStartupDetachPrecedesManagementOnly proves the startup path itself uses
// the long budget before publishing management-only state.
func TestStartupDetachPrecedesManagementOnly(t *testing.T) {
	holdMemoryLimit(t)
	d, runner := func() (*Daemon, *deadlineRunner) {
		runner := &deadlineRunner{}
		cfg := quietConfig(t)
		d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
		d.readTopology = func(*model.Config) (topology.Topology, error) {
			return topology.Topology{}, errors.New("route snapshot unavailable")
		}
		return d, runner
	}()
	t.Cleanup(d.shutdown)
	started := time.Now()
	d.mu.Lock()
	blocked, err := d.startLocked(t.Context(), d.applyLocked)
	d.mu.Unlock()
	require.NoError(t, err, "startup")
	require.NotNil(t, blocked, "startup: expected blocked")
	assertDeadlineWithin(t, runner.deadlines, started, 9*time.Second, 11*time.Second)
}
