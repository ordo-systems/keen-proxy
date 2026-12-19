//go:build linux && keenproxy_netns

package daemon

import (
	"context"
	"strings"
	"testing"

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
		if err := run(ctx, "", name, "-w", "-t", "filter", "-X", netfilter.ChainQUIC); err != nil {
			r.t.Fatalf("remove chain between restore and insert: %v", err)
		}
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
				if err := fw.Remove(context.Background(), plan); err != nil {
					t.Errorf("clean up test firewall: %v", err)
				}
			})
			d := New(Options{Firewall: fw})
			d.plan, d.planOn = plan, true
			ctx := t.Context()
			d.mu.Lock()
			d.checkFirewall(ctx, "netfilter_hook")
			d.mu.Unlock()

			if runner.insertError == nil || !strings.Contains(runner.insertError.Error(), "Couldn't load target `KEENPROXY_QUIC'") {
				t.Fatalf("did not reproduce missing-chain error: %v", runner.insertError)
			}
			entries := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
			if len(entries) != 1 || entries[0].Firewall == nil || entries[0].Firewall.Outcome != tc.outcome {
				t.Fatalf("wanted outcome %s after real insertion failure %v: %+v", tc.outcome, runner.insertError, entries)
			}
			event := entries[0].Firewall
			if tc.outcome == "apply_failed" {
				want := journal.FirewallCheck{Table: "filter", Chain: "FORWARD", Target: netfilter.ChainQUIC, ExitCode: 2, Reason: netfilter.MissingJumpTarget}
				if runner.removals != 1 || event.Insert == nil || *event.Insert != want || event.Before == nil || event.Before.Target != netfilter.ChainTCP || event.After != nil {
					t.Fatalf("expected one retry and separate insertion evidence: removals left=%d, event=%+v", runner.removals, event)
				}
				return
			}
			if event.Insert != nil || event.ApplyError != "" || event.Restore != nil {
				t.Fatalf("successful retry retained stale failure evidence: %+v", event)
			}
			if failed := fw.Check(ctx, plan); failed != nil {
				t.Fatalf("missing jump after recovery: %v", failed)
			}
		})
	}
}
