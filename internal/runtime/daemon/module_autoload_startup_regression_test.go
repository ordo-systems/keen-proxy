package daemon

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestKernelModuleAutoloadFollowsExplicitOptInInBothModes(t *testing.T) {
	for _, mode := range []model.InterceptMode{model.InterceptRedirect, model.InterceptTProxy} {
		for _, tc := range []struct {
			name    string
			markers []string
			want    []string
		}{
			{"disabled", nil, nil},
			{"guard enabled", []string{"guard"}, []string{"guard"}},
			{"tproxy enabled", []string{"tproxy"}, []string{"tproxy"}},
		} {
			t.Run(string(mode)+"/"+tc.name, func(t *testing.T) {
				holdMemoryLimit(t)
				cfg := quietConfig(t)
				cfg.Intercept.Mode = mode
				path := writeSavedConfig(t, cfg)
				for _, feature := range tc.markers {
					writeAutoloadFixture(t, path+".autoload-"+feature, "")
				}
				d := newMemoryDaemon(t, path, &recoveryFirewall{})
				t.Cleanup(d.shutdown)
				d.tproxyProbe = func(context.Context) kmods.TProxyReadiness {
					return kmods.TProxyReadiness{State: kmods.TProxyReady}
				}
				var calls []string
				d.moduleAutoload = func(_ context.Context, feature string) (bool, error) {
					calls = append(calls, feature)
					return true, nil
				}
				activated := 0
				var activatedMode model.InterceptMode
				d.mu.Lock()
				blocked, err := d.startLocked(t.Context(), func(_ context.Context, cfg *model.Config) error {
					activated++
					activatedMode = cfg.Intercept.Mode
					return nil
				})
				d.mu.Unlock()
				require.NoError(t, err, "startup want active")
				require.Nil(t, blocked, "startup want active")
				require.Equal(t, 1, activated, "startup want active")
				require.Equal(t, mode, activatedMode, "startup activation mode")
				require.Equal(t, tc.want, calls, "autoload calls")
				entries := d.Journal(journal.Audit).Find(journal.Query{Text: FirmwareModuleLoadAction}, nil).Entries
				require.Len(t, entries, len(tc.want), "module load audits = %+v, want only %v", entries, tc.want)
				for _, feature := range tc.want {
					assert.True(t, hasModuleLoadAudit(d, feature, "ok", "registration verified"), "missing verified autoload audit for %s", feature)
				}
			})
		}
	}
}

func TestKernelModuleAutoloadFailureBehaviorByMode(t *testing.T) {
	failure := errors.New("firmware descriptor not found")
	for _, tc := range []struct {
		name           string
		mode           model.InterceptMode
		markers        []string
		failFeature    string
		readinessState string
		wantBlocked    bool
		wantActivated  int
	}{
		{"redirect tproxy failure is optional", model.InterceptRedirect, []string{"tproxy"}, "tproxy", kmods.TProxyUnknown, false, 1},
		{"redirect guard failure is optional", model.InterceptRedirect, []string{"guard", "tproxy"}, "guard", kmods.TProxyUnknown, false, 1},
		{"tproxy guard failure is optional", model.InterceptTProxy, []string{"guard", "tproxy"}, "guard", kmods.TProxyUnknown, false, 1},
		{"tproxy failure blocks unresolved readiness", model.InterceptTProxy, []string{"guard", "tproxy"}, "tproxy", kmods.TProxyUnknown, true, 0},
		{"verified readiness supersedes tproxy failure", model.InterceptTProxy, []string{"guard", "tproxy"}, "tproxy", kmods.TProxyReady, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			holdMemoryLimit(t)
			cfg := quietConfig(t)
			cfg.Intercept.Mode = tc.mode
			path := writeSavedConfig(t, cfg)
			for _, feature := range tc.markers {
				writeAutoloadFixture(t, path+".autoload-"+feature, "")
			}
			var logs bytes.Buffer
			d := newMemoryDaemon(t, path, &recoveryFirewall{})
			t.Cleanup(d.shutdown)
			d.log = slog.New(slog.NewTextHandler(&logs, nil))
			var calls []string
			d.moduleAutoload = func(_ context.Context, feature string) (bool, error) {
				calls = append(calls, feature)
				if feature == tc.failFeature {
					return false, failure
				}
				return true, nil
			}
			probes := 0
			d.tproxyProbe = func(context.Context) kmods.TProxyReadiness {
				probes++
				return kmods.TProxyReadiness{State: tc.readinessState}
			}
			activated := 0
			d.mu.Lock()
			blocked, err := d.startLocked(t.Context(), func(context.Context, *model.Config) error {
				activated++
				return nil
			})
			d.mu.Unlock()
			require.NoError(t, err, "startup")
			require.Equal(t, tc.wantBlocked, blocked != nil, "startup blocked")
			require.Equal(t, tc.wantActivated, activated, "startup activated")
			require.Equal(t, tc.markers, calls, "autoload calls")
			wantProbes := 0
			if tc.mode == model.InterceptTProxy {
				wantProbes = 1
			}
			require.Equal(t, wantProbes, probes, "tproxy probes")
			assert.True(t, hasModuleLoadAudit(d, tc.failFeature, "error", failure.Error()), "missing autoload failure audit for %s", tc.failFeature)
			assert.Contains(t, logs.String(), "firmware module autoload failed", "missing autoload failure log for %s", tc.failFeature)
			assert.Contains(t, logs.String(), "feature="+tc.failFeature, "missing autoload failure log for %s", tc.failFeature)
			assert.Contains(t, logs.String(), failure.Error(), "missing autoload failure log for %s", tc.failFeature)
			for _, feature := range tc.markers {
				if feature != tc.failFeature {
					assert.True(t, hasModuleLoadAudit(d, feature, "ok", "registration verified"), "missing verified autoload audit for %s", feature)
				}
			}
		})
	}
}

func TestKernelModuleAutoloadCancellationDuringGuardStopsNextModule(t *testing.T) {
	unrelatedFailure := errors.New("firmware descriptor not found")
	for _, mode := range []model.InterceptMode{model.InterceptRedirect, model.InterceptTProxy} {
		for _, tc := range []struct {
			name          string
			guardVerified bool
			guardErr      error
			useCtxErr     bool
			wantAudit     bool
			wantAuditErr  bool
		}{
			{name: "matching cancellation stops silently", useCtxErr: true},
			{name: "verified success keeps audit then stops", guardVerified: true, wantAudit: true},
			{name: "unrelated failure stays audited", guardErr: unrelatedFailure, wantAudit: true, wantAuditErr: true},
			{name: "timeout does not match cancellation", guardErr: context.DeadlineExceeded, wantAudit: true, wantAuditErr: true},
		} {
			t.Run(string(mode)+"/"+tc.name, func(t *testing.T) {
				holdMemoryLimit(t)
				cfg := quietConfig(t)
				cfg.Intercept.Mode = mode
				path := writeSavedConfig(t, cfg)
				writeAutoloadFixture(t, path+".autoload-guard", "")
				writeAutoloadFixture(t, path+".autoload-tproxy", "")
				var logs bytes.Buffer
				d := newMemoryDaemon(t, path, &recoveryFirewall{})
				t.Cleanup(d.shutdown)
				d.log = slog.New(slog.NewTextHandler(&logs, nil))
				d.tproxyProbe = func(context.Context) kmods.TProxyReadiness {
					return kmods.TProxyReadiness{State: kmods.TProxyReady}
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var calls []string
				d.moduleAutoload = func(_ context.Context, feature string) (bool, error) {
					calls = append(calls, feature)
					if feature != "guard" {
						return true, nil
					}
					cancel()
					if tc.useCtxErr {
						return false, ctx.Err()
					}
					if tc.guardErr != nil {
						return false, tc.guardErr
					}
					return tc.guardVerified, nil
				}
				activated := 0
				d.mu.Lock()
				blocked, err := d.startLocked(ctx, func(context.Context, *model.Config) error {
					activated++
					return nil
				})
				d.mu.Unlock()
				require.NoError(t, err, "canceled startup")
				require.Nil(t, blocked, "canceled startup")
				require.Zero(t, activated, "canceled startup want no activation")
				require.Equal(t, []string{"guard"}, calls, "autoload calls")
				entries := d.Journal(journal.Audit).Find(journal.Query{Text: FirmwareModuleLoadAction}, nil).Entries
				if !tc.wantAudit {
					require.Empty(t, entries, "canceled guard emitted firmware load audit: %+v", entries)
				} else {
					require.Len(t, entries, 1, "module load audits = %+v, want one guard entry", entries)
					require.Equal(t, "guard", entries[0].Target, "module load audits = %+v, want one guard entry", entries)
					if tc.wantAuditErr {
						require.Equal(t, "error", entries[0].Result, "guard audit = %+v", entries[0])
						require.Contains(t, entries[0].Details, tc.guardErr.Error(), "guard audit = %+v", entries[0])
					} else {
						require.Equal(t, "ok", entries[0].Result, "guard audit = %+v", entries[0])
						require.Contains(t, entries[0].Details, "registration verified", "guard audit = %+v", entries[0])
					}
				}
				if tc.wantAuditErr {
					assert.Contains(t, logs.String(), "firmware module autoload failed", "missing guard failure log")
					assert.Contains(t, logs.String(), tc.guardErr.Error(), "missing guard failure log")
				} else {
					assert.NotContains(t, logs.String(), "firmware module autoload failed", "canceled startup emitted false failure log")
				}
			})
		}
	}
}

func TestRedirectTProxyEnrollmentDoesNotClassifyActivationFailureAsRecoverable(t *testing.T) {
	for _, tc := range []struct {
		name    string
		cause   error
		pending bool
	}{
		{"policy route failure", errors.Join(errPolicyRouteAcquisition, errors.New("conflicting policy rule")), false},
		{"pending plan failure", errors.New("synthetic activation failure"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			holdMemoryLimit(t)
			cfg := quietConfig(t)
			cfg.Intercept.Mode = model.InterceptRedirect
			path := writeSavedConfig(t, cfg)
			writeAutoloadFixture(t, path+".autoload-tproxy", "")
			d := newMemoryDaemon(t, path, &recoveryFirewall{})
			t.Cleanup(d.shutdown)
			d.moduleAutoload = func(context.Context, string) (bool, error) { return true, nil }
			d.tproxyProbe = func(context.Context) kmods.TProxyReadiness {
				assert.Fail(t, "REDIRECT startup probed TPROXY readiness")
				return kmods.TProxyReadiness{State: kmods.TProxyReady}
			}
			reportedBlocked := false
			d.opt.OnStartupBlocked = func() { reportedBlocked = true }
			activated := 0
			d.mu.Lock()
			blocked, err := d.startLocked(t.Context(), func(context.Context, *model.Config) error {
				activated++
				d.planPending = tc.pending
				return tc.cause
			})
			d.mu.Unlock()
			require.Nil(t, blocked, "want fatal activation failure")
			require.ErrorIs(t, err, tc.cause, "want fatal activation failure")
			require.False(t, reportedBlocked, "want fatal activation failure")
			require.Equal(t, 1, activated, "want fatal activation failure")
			require.Nil(t, d.Config(), "want fatal activation failure")
		})
	}
}

func hasModuleLoadAudit(d *Daemon, feature, result, detail string) bool {
	entries := d.Journal(journal.Audit).Find(journal.Query{Text: FirmwareModuleLoadAction}, nil).Entries
	return slices.ContainsFunc(entries, func(entry journal.Entry) bool {
		return entry.Target == feature && entry.Result == result && strings.Contains(entry.Details, detail)
	})
}
