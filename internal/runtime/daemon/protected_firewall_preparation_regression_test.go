package daemon

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
)

// protectedPreparationRunner never executes a command. Its inventory includes
// the accepted table only when native interception already exists.
type protectedPreparationRunner struct {
	calls                []string
	dryRunErr, detachErr error
	nativeInstalled      bool
}

func (r *protectedPreparationRunner) Capture(_ context.Context, name string, args ...string) ([]byte, error) {
	r.calls = append(r.calls, "inspect")
	if name != "nft" || !slices.Equal(args, []string{"-j", "-a", "list", "tables"}) {
		return nil, errors.New("unexpected synthetic inventory query")
	}
	if r.nativeInstalled {
		return []byte(`{"nftables":[{"table":{"family":"inet","name":"fw4","handle":1}},{"table":{"family":"ip","name":"keenproxy","handle":37,"comment":"keenproxy-managed-v1"}}]}`), nil
	}
	return []byte(`{"nftables":[{"table":{"family":"inet","name":"fw4","handle":1}}]}`), nil
}

func (r *protectedPreparationRunner) Run(_ context.Context, input, name string, args ...string) error {
	switch {
	case name == "nft" && slices.Equal(args, []string{"-c", "-f", "-"}) &&
		strings.Contains(input, "create table ip keenproxy "):
		r.calls = append(r.calls, "nft check")
		return r.dryRunErr
	case name == "synthetic-iptables" && len(args) == 5 && args[3] == "-S":
		r.calls = append(r.calls, args[2]+"/"+args[4])
		return nil
	case name == "synthetic-restore" && slices.Equal(args, []string{"-w", "--noflush", "--test"}) &&
		strings.Contains(input, "*nat\n"):
		r.calls = append(r.calls, "iptables check")
		return r.dryRunErr
	case name == "nft" && slices.Equal(args, []string{"-f", "-"}) && input == "delete table ip handle 37\n":
		r.calls = append(r.calls, "detach native")
		if r.detachErr == nil {
			r.nativeInstalled = false
		}
		return r.detachErr
	default:
		r.calls = append(r.calls, "unexpected")
		return errors.New("unexpected synthetic firewall command")
	}
}

func TestProtectedFirewallPreparationRegression(t *testing.T) {
	failure := errors.New("synthetic validation rejection")
	detachFailure := errors.New("synthetic native detach failure")
	reverseCheck := []string{"nat/PREROUTING", "filter/FORWARD", "filter/INPUT", "iptables check"}
	reverseDetach := append(slices.Clone(reverseCheck), "inspect", "detach native")
	for _, tc := range []struct {
		name                              string
		native, reverse, preflight        bool
		blocked, pending                  bool
		checkErr, detachErr, wantErr      error
		wantCause                         error
		wantStage                         string
		wantCalls                         []string
		wantDetach, wantForget, wantRoute bool
	}{
		{name: "native_check", native: true, preflight: true, wantCalls: []string{"inspect", "nft check"}},
		{name: "native_check_rejects", native: true, preflight: true, checkErr: failure,
			wantErr: failure, wantCause: errNFTPreflight, wantStage: "native nftables preflight", wantCalls: []string{"inspect", "nft check"}},
		{name: "native_reuse", native: true},
		{name: "legacy_reuse", preflight: true},
		{name: "reverse_check_rejects_before_cleanup", reverse: true, preflight: true, blocked: true, pending: true,
			checkErr: failure, wantErr: failure, wantCause: errIPTablesPreflight, wantStage: "iptables migration preflight", wantCalls: reverseCheck},
		{name: "reverse_live", reverse: true, preflight: true, wantCalls: reverseCheck},
		{name: "reverse_live_pending", reverse: true, preflight: true, pending: true, wantDetach: true, wantCalls: reverseDetach},
		{name: "reverse_live_pending_failure", reverse: true, preflight: true, pending: true, detachErr: detachFailure,
			wantErr: detachFailure, wantStage: "detach residual native interception rules", wantCalls: reverseDetach},
		{name: "reverse_blocked_pending", reverse: true, preflight: true, blocked: true, pending: true,
			wantDetach: true, wantForget: true, wantRoute: true, wantCalls: reverseDetach},
		{name: "reverse_blocked_pending_failure", reverse: true, preflight: true, blocked: true, pending: true,
			detachErr: detachFailure, wantErr: detachFailure, wantCalls: reverseDetach},
		{name: "reverse_reuse_cleans_pending", reverse: true, pending: true, wantDetach: true, wantCalls: []string{"inspect", "detach native"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			previous := &model.Config{}
			candidate := &model.Config{}
			if tc.reverse {
				previous.Firewall.Backend = model.FirewallBackendNFTables
			}
			if tc.native {
				candidate.Firewall.Backend = model.FirewallBackendNFTables
			} else {
				candidate.Firewall.Backend = model.FirewallBackendIPTables
			}
			r := &protectedPreparationRunner{dryRunErr: tc.checkErr, detachErr: tc.detachErr, nativeInstalled: tc.reverse}
			d := &Daemon{
				cfg: previous,
				log: slog.New(slog.DiscardHandler),
				opt: Options{Firewall: &netfilter.Firewall{Run: r, IPTables: "synthetic-iptables", Restore: "synthetic-restore"}},
				interceptionRuntime: interceptionRuntime{
					plan:                netfilter.Plan{Backend: previous.Firewall.Backend, Interfaces: []string{"fixture-old"}},
					planOn:              tc.reverse,
					ingressInstalled:    tc.reverse,
					planDetachPending:   tc.pending,
					routeReleasePending: tc.blocked,
				},
			}
			if tc.blocked {
				d.apply.startupBlocked = make(chan struct{})
			}
			releases := 0
			d.routeRelease = func() error { releases++; return nil }
			if tc.wantRoute {
				d.routeRelease = func() error {
					releases++
					assert.False(t, r.nativeInstalled, "route released before the residual native table was retired")
					assert.Empty(t, d.plan.Backend, "route released before the residual native table was retired")
					assert.False(t, d.planDetachPending, "route released before the residual native table was retired")
					return nil
				}
			}
			plan := netfilter.Plan{Backend: candidate.Firewall.Backend, Mode: model.InterceptRedirect, TCPPort: 10500, DNSPort: 10501}
			d.mu.Lock()
			err := d.prepareProtectedFirewallLocked(t.Context(), candidate, plan, tc.preflight)
			d.mu.Unlock()
			if tc.wantErr == nil {
				assert.NoError(t, err, "preparation error")
			} else {
				assert.ErrorIs(t, err, tc.wantErr, "preparation error cause")
			}
			if tc.wantCause != nil {
				assert.ErrorIs(t, err, tc.wantCause, "preparation error classification")
			}
			var staged *configStageError
			if tc.wantStage != "" {
				if assert.ErrorAs(t, err, &staged, "preparation stage") {
					assert.Equal(t, tc.wantStage, staged.reason, "preparation stage")
				}
			} else {
				assert.False(t, errors.As(err, &staged), "unexpected preparation stage %v", staged)
			}
			assert.Equal(t, tc.wantCalls, r.calls, "firewall operations")
			assert.Equal(t, tc.reverse && !tc.wantDetach, r.nativeInstalled, "nativeInstalled")
			assert.Equal(t, tc.reverse && !tc.wantDetach, d.planOn, "planOn")
			assert.Equal(t, tc.pending && !tc.wantDetach, d.planDetachPending, "planDetachPending")
			assert.Equal(t, tc.wantForget, len(d.plan.Interfaces) == 0, "plan.Interfaces cleared: %v", d.plan.Interfaces)
			assert.Equal(t, tc.wantRoute, releases == 1, "route releases = %d", releases)
			assert.Equal(t, tc.wantRoute, d.routeRelease == nil, "routeRelease cleared")
			assert.Equal(t, tc.blocked && !tc.wantRoute, d.routeReleasePending, "routeReleasePending")
			assert.Same(t, previous, d.cfg, "cfg changed")
		})
	}
}
