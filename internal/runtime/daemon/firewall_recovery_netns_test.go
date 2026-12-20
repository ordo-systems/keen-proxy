//go:build linux && keenproxy_netns

package daemon

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
)

// A second writer removes a real chain at the boundary between restore and insert.
type chainRemovalRunner struct {
	t           *testing.T
	restored    bool
	removals    int
	insertError error
}

func (r *chainRemovalRunner) Run(ctx context.Context, input, name string, args ...string) error {
	run := netfilter.ExecRunner{}.Run
	if r.restored && r.removals > 0 && name == "iptables-legacy" && strings.Join(args, " ") == "-w -t filter -I FORWARD 1 -j KEENPROXY_QUIC" {
		r.removals--
		require.NoError(r.t, run(ctx, "", name, "-w", "-t", "filter", "-X", netfilter.ChainQUIC), "remove chain between restore and insert")
		r.insertError = run(ctx, input, name, args...)
		return r.insertError
	}
	err := run(ctx, input, name, args...)
	if name == "iptables-legacy-restore" && err == nil {
		r.restored = true
	}
	return err
}

// Run in a fresh disposable namespace; existing jumps must not mask the race.
func TestFirewallRecoversWhenChainDisappearsBeforeInsert(t *testing.T) {
	for _, tc := range []struct {
		name     string
		removals int
		outcome  string
	}{
		{"transient", 1, "restored"},
		{"persistent", 3, "apply_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := &chainRemovalRunner{t: t, removals: tc.removals}
			fw := &netfilter.Firewall{Run: runner, IPTables: "iptables-legacy", Restore: "iptables-legacy-restore"}
			plan := netfilter.Plan{Mode: model.InterceptTProxy}
			t.Cleanup(func() {
				assert.NoError(t, fw.Remove(context.Background(), plan), "clean up test firewall")
			})
			d := New(Options{Firewall: fw})
			d.plan, d.planOn = plan, true
			ctx := t.Context()
			d.mu.Lock()
			d.checkFirewall(ctx, "netfilter_hook")
			d.mu.Unlock()

			require.Error(t, runner.insertError, "did not reproduce missing-chain error")
			require.ErrorContains(t, runner.insertError, "Couldn't load target `KEENPROXY_QUIC'", "did not reproduce missing-chain error: %v", runner.insertError)
			entries := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
			require.Len(t, entries, 1, "wanted outcome %s after real insertion failure %v: %+v", tc.outcome, runner.insertError, entries)
			require.NotNil(t, entries[0].Firewall, "wanted outcome %s after real insertion failure %v: %+v", tc.outcome, runner.insertError, entries)
			require.Equal(t, tc.outcome, entries[0].Firewall.Outcome, "wanted outcome %s after real insertion failure %v: %+v", tc.outcome, runner.insertError, entries)
			event := entries[0].Firewall
			if tc.outcome == "apply_failed" {
				want := journal.FirewallCheck{Table: "filter", Chain: "FORWARD", Target: netfilter.ChainQUIC, ExitCode: 2, Reason: netfilter.MissingJumpTarget}
				require.Equal(t, 1, runner.removals, "expected one retry and separate insertion evidence: removals left=%d, event=%+v", runner.removals, event)
				require.NotNil(t, event.Insert, "event=%+v", event)
				require.Equal(t, want, *event.Insert, "event=%+v", event)
				require.NotNil(t, event.Before, "event=%+v", event)
				require.Equal(t, netfilter.ChainTCP, event.Before.Target, "event=%+v", event)
				require.Nil(t, event.After, "event=%+v", event)
				return
			}
			require.Nil(t, event.Insert, "successful retry retained stale failure evidence: %+v", event)
			require.Empty(t, event.ApplyError, "successful retry retained stale failure evidence: %+v", event)
			require.Nil(t, event.Restore, "successful retry retained stale failure evidence: %+v", event)
			require.Nil(t, fw.Check(ctx, plan), "missing jump after recovery")
		})
	}
}
