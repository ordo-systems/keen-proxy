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
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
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
				d.tproxyProbe = func(context.Context) netfilter.TProxyReadiness {
					return netfilter.TProxyReadiness{State: netfilter.TProxyReady}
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
				if err != nil || blocked != nil || activated != 1 {
					t.Fatalf("startup = blocked %t, err %v, activated %d; want active", blocked != nil, err, activated)
				}
				if activatedMode != mode {
					t.Fatalf("startup activation mode = %s, want %s", activatedMode, mode)
				}
				if !slices.Equal(calls, tc.want) {
					t.Fatalf("autoload calls = %v, want %v", calls, tc.want)
				}
				entries := d.Journal(journal.Audit).Find(journal.Query{Text: FirmwareModuleLoadAction}, nil).Entries
				if len(entries) != len(tc.want) {
					t.Fatalf("module load audits = %+v, want only %v", entries, tc.want)
				}
				for _, feature := range tc.want {
					if !hasModuleLoadAudit(d, feature, "ok", "registration verified") {
						t.Errorf("missing verified autoload audit for %s", feature)
					}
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
		{"redirect tproxy failure is optional", model.InterceptRedirect, []string{"tproxy"}, "tproxy", netfilter.TProxyUnknown, false, 1},
		{"redirect guard failure is optional", model.InterceptRedirect, []string{"guard", "tproxy"}, "guard", netfilter.TProxyUnknown, false, 1},
		{"tproxy guard failure is optional", model.InterceptTProxy, []string{"guard", "tproxy"}, "guard", netfilter.TProxyUnknown, false, 1},
		{"tproxy failure blocks unresolved readiness", model.InterceptTProxy, []string{"guard", "tproxy"}, "tproxy", netfilter.TProxyUnknown, true, 0},
		{"verified readiness supersedes tproxy failure", model.InterceptTProxy, []string{"guard", "tproxy"}, "tproxy", netfilter.TProxyReady, false, 1},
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
			d.tproxyProbe = func(context.Context) netfilter.TProxyReadiness {
				probes++
				return netfilter.TProxyReadiness{State: tc.readinessState}
			}
			activated := 0
			d.mu.Lock()
			blocked, err := d.startLocked(t.Context(), func(context.Context, *model.Config) error {
				activated++
				return nil
			})
			d.mu.Unlock()
			if err != nil || (blocked != nil) != tc.wantBlocked || activated != tc.wantActivated {
				t.Fatalf("startup = blocked %t, err %v, activated %d; want blocked %t, activated %d",
					blocked != nil, err, activated, tc.wantBlocked, tc.wantActivated)
			}
			if !slices.Equal(calls, tc.markers) {
				t.Fatalf("autoload calls = %v, want %v", calls, tc.markers)
			}
			wantProbes := 0
			if tc.mode == model.InterceptTProxy {
				wantProbes = 1
			}
			if probes != wantProbes {
				t.Fatalf("tproxy probes = %d, want %d", probes, wantProbes)
			}
			if !hasModuleLoadAudit(d, tc.failFeature, "error", failure.Error()) {
				t.Errorf("missing autoload failure audit for %s", tc.failFeature)
			}
			if !strings.Contains(logs.String(), "firmware module autoload failed") ||
				!strings.Contains(logs.String(), "feature="+tc.failFeature) ||
				!strings.Contains(logs.String(), failure.Error()) {
				t.Errorf("missing autoload failure log for %s: %s", tc.failFeature, logs.String())
			}
			for _, feature := range tc.markers {
				if feature != tc.failFeature && !hasModuleLoadAudit(d, feature, "ok", "registration verified") {
					t.Errorf("missing verified autoload audit for %s", feature)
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
				d.tproxyProbe = func(context.Context) netfilter.TProxyReadiness {
					return netfilter.TProxyReadiness{State: netfilter.TProxyReady}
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
				if err != nil || blocked != nil || activated != 0 {
					t.Fatalf("canceled startup = blocked %t, err %v, activated %d; want no activation", blocked != nil, err, activated)
				}
				if want := []string{"guard"}; !slices.Equal(calls, want) {
					t.Fatalf("autoload calls = %v, want %v", calls, want)
				}
				entries := d.Journal(journal.Audit).Find(journal.Query{Text: FirmwareModuleLoadAction}, nil).Entries
				if !tc.wantAudit {
					if len(entries) != 0 {
						t.Fatalf("canceled guard emitted firmware load audit: %+v", entries)
					}
				} else if len(entries) != 1 || entries[0].Target != "guard" {
					t.Fatalf("module load audits = %+v, want one guard entry", entries)
				} else if tc.wantAuditErr {
					if entries[0].Result != "error" || !strings.Contains(entries[0].Details, tc.guardErr.Error()) {
						t.Fatalf("guard audit = %+v, want error %v", entries[0], tc.guardErr)
					}
				} else if entries[0].Result != "ok" || !strings.Contains(entries[0].Details, "registration verified") {
					t.Fatalf("guard audit = %+v, want verified success", entries[0])
				}
				hasFailureLog := strings.Contains(logs.String(), "firmware module autoload failed")
				if tc.wantAuditErr {
					if !hasFailureLog || !strings.Contains(logs.String(), tc.guardErr.Error()) {
						t.Errorf("missing guard failure log: %s", logs.String())
					}
				} else if hasFailureLog {
					t.Errorf("canceled startup emitted false failure log: %s", logs.String())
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
			d.tproxyProbe = func(context.Context) netfilter.TProxyReadiness {
				t.Error("REDIRECT startup probed TPROXY readiness")
				return netfilter.TProxyReadiness{State: netfilter.TProxyReady}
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
			if blocked != nil || !errors.Is(err, tc.cause) || reportedBlocked || activated != 1 || d.Config() != nil {
				t.Fatalf("startup = blocked %t, err %v, reported %t, activated %d, config published %t; want fatal activation failure",
					blocked != nil, err, reportedBlocked, activated, d.Config() != nil)
			}
		})
	}
}

func hasModuleLoadAudit(d *Daemon, feature, result, detail string) bool {
	entries := d.Journal(journal.Audit).Find(journal.Query{Text: FirmwareModuleLoadAction}, nil).Entries
	return slices.ContainsFunc(entries, func(entry journal.Entry) bool {
		return entry.Target == feature && entry.Result == result && strings.Contains(entry.Details, detail)
	})
}
