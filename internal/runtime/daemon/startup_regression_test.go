package daemon

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
)

func TestStartupPreservesFirstBlockerWhileReportingMissingAssets(t *testing.T) {
	cfg := quietConfig(t)
	cfg.Intercept.Mode = model.InterceptTProxy
	cfg.NativeRuleSets = []model.NativeRuleSet{{ID: "test-set", Name: "Test set", Digest: strings.Repeat("a", 64)}}
	cfg.Groups = []model.Group{{Name: "Test group", Target: model.TargetDirect, NativeRuleSets: []string{"test-set"}}}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), &recoveryFirewall{})
	t.Cleanup(d.shutdown)
	d.tproxyProbe = func(context.Context) kmods.TProxyReadiness {
		return kmods.TProxyReadiness{State: kmods.TProxyUnavailable, Reason: "target_not_registered"}
	}
	d.readTopology = func(*model.Config) (topology.Topology, error) {
		return topology.Topology{}, errors.New("topology unavailable")
	}

	d.mu.Lock()
	blocked, err := d.startLocked(t.Context(), func(context.Context, *model.Config) error {
		t.Error("startup called activation despite failed preflight")
		return nil
	})
	d.mu.Unlock()

	if err != nil || blocked == nil {
		t.Fatalf("startup = blocked %t, %v; want management-only", blocked != nil, err)
	}
	if got := lastAudit(t, d, "Start keenProxy without interception"); !strings.Contains(got, "target_not_registered") {
		t.Errorf("startup audit lost the first blocker: %q", got)
	}
	if statuses := d.NativeSRSStatuses(); len(statuses) != 1 || !statuses[0].RecoveryRequired || statuses[0].ActiveDigest != "" {
		t.Errorf("startup hid missing rule-set recovery: %+v", statuses)
	}
}

func TestStartupEnrollmentDoesNotMaskUnrelatedActivationFailure(t *testing.T) {
	holdMemoryLimit(t)
	cfg := quietConfig(t)
	cfg.Intercept.Mode = model.InterceptTProxy
	path := writeSavedConfig(t, cfg)
	writeAutoloadFixture(t, path+".autoload-tproxy", "")
	d := newMemoryDaemon(t, path, &recoveryFirewall{})
	t.Cleanup(d.shutdown)
	d.moduleAutoload = func(context.Context, string) (bool, error) { return true, nil }
	d.tproxyProbe = func(context.Context) kmods.TProxyReadiness {
		return kmods.TProxyReadiness{State: kmods.TProxyReady}
	}
	d.opt.OnStartupBlocked = func() { t.Error("reported readiness for an unrelated activation failure") }
	failure := errors.New("DNS listener unavailable")

	d.mu.Lock()
	blocked, err := d.startLocked(t.Context(), func(context.Context, *model.Config) error {
		return failure
	})
	d.mu.Unlock()

	if blocked != nil || !errors.Is(err, failure) || d.Config() != nil {
		t.Fatalf("startup = blocked %t, %v; want fatal activation cause and no published configuration", blocked != nil, err)
	}
}

func TestStartupCancellationDoesNotSkipBlockedCleanup(t *testing.T) {
	for _, tc := range []struct {
		name      string
		detachErr error
	}{
		{name: "cleanup succeeds"},
		{name: "cleanup fails", detachErr: errors.New("firewall lock unavailable")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			holdMemoryLimit(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			cfg := quietConfig(t)
			cfg.Intercept.Mode = model.InterceptRedirect
			stale := [3]string{"mangle", "PREROUTING", netfilter.ChainUDP}
			firewall := &recoveryFirewall{deleteErr: tc.detachErr, jumps: map[[3]string]bool{stale: true}}
			d := newMemoryDaemon(t, writeSavedConfig(t, cfg), startupContextRunner{firewall})
			d.opt.OnStartupBlocked = func() { t.Error("reported management readiness after cancellation") }
			d.opt.OnStartupActive = func() { t.Error("reported active readiness after cancellation") }
			t.Cleanup(d.shutdown)

			d.mu.Lock()
			blocked, err := d.startLocked(ctx, func(context.Context, *model.Config) error {
				cancel()
				return fmt.Errorf("saved plan rejected: %w", compile.ErrIngressRuleBudget)
			})
			d.mu.Unlock()

			if blocked != nil || !errors.Is(err, tc.detachErr) || d.Config() != nil {
				t.Fatalf("canceled startup = blocked %t, %v; want no publication and cleanup error %v", blocked != nil, err, tc.detachErr)
			}
			if want := tc.detachErr != nil; firewall.jumps[stale] != want {
				t.Errorf("residual UDP jump present = %t; want %t", firewall.jumps[stale], want)
			}
			// A later daemon shutdown may retry a transient cleanup failure.
			firewall.deleteErr = nil
		})
	}
}

type startupContextRunner struct{ netfilter.Runner }

func (r startupContextRunner) Run(ctx context.Context, input, name string, args ...string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return r.Runner.Run(ctx, input, name, args...)
}
