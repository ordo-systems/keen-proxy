package daemon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/geoip"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/domain/stats"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	rawLogLineBreaks  = "first\nsecond\r\nthird\u2028fourth\u2029fifth"
	flatLogLineBreaks = "first second third fourth fifth"
)

type recordedLog struct {
	message string
	attrs   map[string]string
}

type logCapture struct {
	records []recordedLog
}

func (c *logCapture) Enabled(context.Context, slog.Level) bool { return true }

func (c *logCapture) Handle(_ context.Context, r slog.Record) error {
	rec := recordedLog{message: r.Message, attrs: make(map[string]string)}
	r.Attrs(func(a slog.Attr) bool {
		rec.attrs[a.Key] = a.Value.String()
		return true
	})
	c.records = append(c.records, rec)
	return nil
}

func (c *logCapture) WithAttrs([]slog.Attr) slog.Handler { return c }
func (c *logCapture) WithGroup(string) slog.Handler      { return c }

func (c *logCapture) reason(t *testing.T, message string) string {
	t.Helper()
	for _, rec := range c.records {
		if rec.message != message {
			continue
		}
		reason, ok := rec.attrs["reason"]
		require.True(t, ok, "log %q has no reason attribute: %+v", message, rec.attrs)
		return reason
	}
	require.FailNowf(t, "missing log", "missing log %q in %+v", message, c.records)
	return ""
}

func TestRecoverProtectedApplyFailureLogsSanitizedReasons(t *testing.T) {
	holdMemoryLimit(t)
	jump := func() *netfilter.JumpInsertFailure {
		return &netfilter.JumpInsertFailure{
			Jump:   netfilter.Jump{Table: "nat", From: "PREROUTING", To: "fixture-target"},
			Reason: rawLogLineBreaks, ExitCode: 3, Err: errors.New("private detail"),
		}
	}
	wantJump := "apply interception configuration: could not insert firewall jump (" + flatLogLineBreaks + ", exit 3)"

	t.Run("activation", func(t *testing.T) {
		cfg := quietConfig(t)
		d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), &gateRunner{})
		capture := &logCapture{}
		d.log = slog.New(capture)
		d.cfg = cfg
		d.live.Store(cfg)
		entry, _ := d.recoverProtectedApplyFailureLocked(jump(), applyRollbackCheckpoint{previous: cfg}, true)
		require.NotNil(t, entry)
		require.Equal(t, "Configuration apply failed", entry.Action)
		got := capture.reason(t, "configuration failed to activate, interception remains inactive")
		require.Equal(t, wantJump, got)
		require.False(t, strings.ContainsAny(got, "\r\n\u2028\u2029"), "activation log reason must be one line: %q", got)
	})

	t.Run("rollback failure", func(t *testing.T) {
		previous := &model.Config{Revision: "previous"}
		d := newApplyFailureFixture(&model.Config{Revision: "draft"})
		capture := &logCapture{}
		d.log = slog.New(capture)
		rollbackProblem := &compile.WireGuardError{
			Connection: "fixture-peer",
			Problems:   []string{rawLogLineBreaks},
		}
		d.readTopology = func(cfg *model.Config) (topology.Topology, error) {
			assert.Same(t, previous, cfg, "rollback read configuration")
			return topology.Topology{}, rollbackProblem
		}
		failure := jump()
		entry, err := d.recoverProtectedApplyFailureLocked(failure, applyRollbackCheckpoint{
			previous: previous, ingress: []string{"old-lan"},
		}, false)
		require.ErrorIs(t, err, failure)
		require.NotNil(t, entry)
		require.Equal(t, "Configuration apply failed", entry.Action)
		gotDraft := capture.reason(t, "new configuration failed to apply, restoring previous configuration")
		require.Equal(t, wantJump, gotDraft)
		require.False(t, strings.ContainsAny(gotDraft, "\r\n\u2028\u2029"), "draft failure log reason must be one line: %q", gotDraft)
		wantRollback := `connection "fixture-peer": wireguard ` + flatLogLineBreaks + "; correct the connection and apply"
		gotRollback := capture.reason(t, "rollback also failed")
		require.Equal(t, wantRollback, gotRollback)
		require.False(t, strings.ContainsAny(gotRollback, "\r\n\u2028\u2029"), "rollback failure log reason must be one line: %q", gotRollback)
	})
}

type startupCaptureRunner struct{ err error }

func (r startupCaptureRunner) Run(context.Context, string, string, ...string) error { return nil }

func (r startupCaptureRunner) Capture(context.Context, string, ...string) ([]byte, error) {
	return nil, r.err
}

func TestRunLogsSanitizedStartupFailureReason(t *testing.T) {
	holdMemoryLimit(t)
	cfg := quietConfig(t)
	cfg.Firewall.Backend = model.FirewallBackendIPTables
	cfg.Intercept.Mode = model.InterceptRedirect
	failure := &compile.WireGuardError{
		Connection: "fixture-peer",
		Problems:   []string{rawLogLineBreaks},
	}
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), startupCaptureRunner{err: failure})
	d.opt.NativeOpenWrt = true
	d.opt.InitialConfig = cfg
	d.readNDMS = func(context.Context) (ndmsSnapshot, string) { return ndmsSnapshot{}, "" }
	capture := &logCapture{}
	d.log = slog.New(capture)

	require.ErrorIs(t, d.Run(t.Context()), failure)
	want := `connection "fixture-peer": wireguard ` + flatLogLineBreaks + "; correct the connection and apply"
	got := capture.reason(t, "keenProxy stopped with an error")
	require.Equal(t, want, got)
	require.False(t, strings.ContainsAny(got, "\r\n\u2028\u2029"), "startup failure log reason must be one line: %q", got)
}

func TestStageRouteMetadataPreservesSelectorHeads(t *testing.T) {
	cfg := &model.Config{Connections: []model.Connection{
		{ID: "primary", Name: "Primary"},
		{ID: "backup", Name: "Backup"},
	}}
	tests := []struct {
		name      string
		out       compile.Output
		selection stats.RouteSelection
		wantExit  string
		wantNote  string
	}{
		{
			name:      "empty",
			selection: stats.RouteSelection{Routed: "literal", Member: "literal", Leaf: "literal"},
			wantExit:  "literal",
		},
		{
			name:      "direct selector",
			out:       compile.Output{DirectSelectorHeads: map[string]string{"selector": "primary"}},
			selection: stats.RouteSelection{Routed: "selector", Member: "selector", Leaf: "selector"},
			wantExit:  "primary",
		},
		{
			name:      "failover only",
			out:       compile.Output{Failover: []compile.FailoverChain{{ID: "backup", Tag: "failover-backup"}}},
			selection: stats.RouteSelection{Routed: "failover-backup", Member: "failover-backup", Leaf: "failover-backup"},
			wantExit:  "backup",
		},
		{
			name: "both with fallback description",
			out: compile.Output{
				DirectSelectorHeads: map[string]string{"selector": "primary"},
				Failover:            []compile.FailoverChain{{ID: "backup", Tag: "failover-backup"}},
			},
			selection: stats.RouteSelection{Routed: "selector", Member: "backup", Leaf: "fallback-leaf"},
			wantExit:  "fallback-leaf",
			wantNote:  " · fallback: «Primary» is unavailable",
		},
		{
			name: "failover replaces shared selector head",
			out: compile.Output{
				DirectSelectorHeads: map[string]string{"shared": "primary"},
				Failover:            []compile.FailoverChain{{ID: "backup", Tag: "shared"}},
			},
			selection: stats.RouteSelection{Routed: "shared", Member: "shared", Leaf: "shared"},
			wantExit:  "backup",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &Daemon{cfg: cfg}
			d.stageRouteMetadataLocked(tt.out)
			require.NotNil(t, d.apply.stagedRouteMetadata, "route metadata was not staged")
			exit, note := d.apply.stagedRouteMetadata.describeExit(cfg, tt.selection)
			require.Equal(t, tt.wantExit, exit)
			require.Equal(t, tt.wantNote, note)
		})
	}
}

func TestDaemonConstructorRegression(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		setConstructorMemoryLimit(t, "", math.MaxInt64)
		d := New(Options{})
		checkConstructorMemory(t, d, math.MaxInt64, 805306368)
		assert.Equal(t, 30*time.Second, d.opt.WatchInterval, "default watchdog interval")
		assert.Same(t, slog.Default(), d.log, "daemon did not select the default logger")
		assert.NotNil(t, d.opt.DeviceNames, "default device name lookup was not registered")
		assert.Equal(t, "/opt/var/lib/keenproxy/rule-sets", d.opt.RuleSetDir, "default rule-set directory")
		assert.Equal(t, "/opt/var/lib/keenproxy/rule-sets/native", d.nativeSRSDir, "default native rule-set directory")
		assert.Equal(t, "/opt/var/lib/keenproxy/fake-ip.db", d.eng.FakeIPRuntime.Path, "default FakeIP database path")
		for _, kind := range []journal.Kind{journal.Routes, journal.Audit, journal.System} {
			assert.NotNil(t, d.Journal(kind), "missing default %s journal", kind)
		}
		checkConstructorConnectionError(t, d, d.Journal(journal.System))
	})

	t.Run("supplied", func(t *testing.T) {
		const limit = 384 * 1024 * 1024
		setConstructorMemoryLimit(t, "", limit)
		dir := t.TempDir()
		system := journal.NewSet("")[journal.System]
		journals := journal.Set{journal.System: system}
		log := slog.New(slog.NewTextHandler(io.Discard, nil))
		cfg := &model.Config{}
		fw := &netfilter.Firewall{}
		const mac = "02:00:00:00:00:01"
		d := New(Options{
			InitialConfig: cfg, Firewall: fw, Log: log, Journals: journals,
			ConfigPath: filepath.Join(dir, "config.yaml"), RuleSetDir: filepath.Join(dir, "rules"),
			WatchInterval: 7 * time.Second, SingBoxLog: filepath.Join(dir, "sing-box.log"),
			DeviceNames: func(context.Context, map[string]netip.Addr) map[string]devices.Name {
				return map[string]devices.Name{mac: {Hostname: "synthetic-client"}}
			},
		})
		checkConstructorMemory(t, d, limit, limit)
		assert.Same(t, cfg, d.opt.InitialConfig, "constructor replaced caller-supplied initial config")
		assert.Same(t, fw, d.opt.Firewall, "constructor replaced caller-supplied firewall")
		assert.Same(t, log, d.log, "constructor replaced caller-supplied logger")
		assert.Equal(t, 7*time.Second, d.opt.WatchInterval, "supplied watchdog interval")
		assert.Equal(t, filepath.Join(dir, "rules"), d.opt.RuleSetDir, "supplied rule-set directory")
		assert.Equal(t, filepath.Join(dir, "config.yaml.native-srs"), d.nativeSRSDir, "native assets did not follow configuration")
		assert.Equal(t, filepath.Join(dir, "config.yaml.fake-ip.db"), d.eng.FakeIPRuntime.Path, "FakeIP database did not follow configuration")
		assert.Equal(t, filepath.Join(dir, "sing-box.log"), d.eng.LogOutput, "engine log path")
		require.NotNil(t, d.opt.DeviceNames, "constructor discarded the supplied name lookup")
		// If defaulting mistakenly replaces the fake, cancellation stops the
		// production lookup before any platform check or discovery.
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		assert.Equal(t, "synthetic-client", d.opt.DeviceNames(ctx, nil)[mac].Hostname, "supplied name lookup")
		audit := journal.NewSet("")[journal.Audit]
		journals[journal.Audit] = audit
		assert.Same(t, audit, d.Journal(journal.Audit), "daemon no longer shares the supplied journal set")
		checkConstructorConnectionError(t, d, system)
	})

	t.Run("explicit_off_without_system_journal", func(t *testing.T) {
		setConstructorMemoryLimit(t, "off", math.MaxInt64)
		dir := t.TempDir()
		d := New(Options{Journals: journal.Set{}, RuleSetDir: filepath.Join(dir, "rules")})
		checkConstructorMemory(t, d, math.MaxInt64, math.MaxInt64)
		assert.Nil(t, d.Journal(journal.System), "an explicitly empty journal set gained a system journal")
		assert.Nil(t, d.eng.OnConnectionError, "an explicitly empty journal set gained a connection error callback")
		assert.Equal(t, filepath.Join(dir, "rules", "native"), d.nativeSRSDir, "native assets did not follow the supplied rule-set directory")
	})
}

func setConstructorMemoryLimit(t *testing.T, env string, limit int64) {
	t.Helper()
	t.Setenv("GOMEMLIMIT", env)
	if env == "" {
		require.NoError(t, os.Unsetenv("GOMEMLIMIT"))
	}
	previous := debug.SetMemoryLimit(limit)
	t.Cleanup(func() { debug.SetMemoryLimit(previous) })
}

func checkConstructorMemory(t *testing.T, d *Daemon, baseline, fallback int64) {
	t.Helper()
	// Read the staged budget without starting the daemon or applying a policy.
	assert.Equal(t, baseline, d.apply.memoryBaseline, "memory baseline")
	assert.Equal(t, baseline, d.apply.memoryActive, "memory active")
	assert.Equal(t, fallback, d.apply.memoryDefault, "memory default")
	requireLimit(t, baseline)
}

func checkConstructorConnectionError(t *testing.T, d *Daemon, system *journal.Journal) {
	t.Helper()
	require.NotNil(t, system, "system journal connection error callback was not wired")
	require.NotNil(t, d.eng.OnConnectionError, "system journal connection error callback was not wired")
	d.eng.OnConnectionError(netip.MustParseAddr("192.0.2.10"), "synthetic connection failure")
	entries := system.Find(journal.Query{}, nil).Entries
	if assert.Len(t, entries, 1, "system journal did not record the engine error: %+v", entries) {
		assert.Equal(t, "sing-box", entries[0].Source, "system journal entry source")
		assert.Contains(t, entries[0].Message, "synthetic connection failure", "system journal entry message")
	}
}

func TestDaemonRunAdmissionAndCleanup(t *testing.T) {
	const duplicateReason = "daemon cannot run more than once"
	const startupReason = "load configuration: configuration file or directory could not be accessed"
	startFailed := [3]string{"Start keenProxy", "error", startupReason}
	stopFailed := [3]string{"Stop keenProxy", "error", "interception cleanup failed"}
	ctx := context.Background()

	for _, tc := range []struct {
		name   string
		prior  context.Context
		closed bool
	}{
		{"already admitted", ctx, false},
		{"already closed", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, logs := newRejectedRunFixture()
			d.runCtx, d.closed = tc.prior, tc.closed
			d.ndms.latest.policies = []NDMSPolicy{{ID: "retained"}}
			polls, releases := 0, 0
			d.readNDMS = func(got context.Context) (ndmsSnapshot, string) {
				polls++
				assert.True(t, got == ctx, "initial poll did not receive the caller's context")
				return ndmsSnapshot{policies: []NDMSPolicy{{ID: "rejected"}}}, ""
			}
			d.routeRelease = func() error { releases++; return nil }
			assert.EqualError(t, d.Run(ctx), duplicateReason)
			assert.Equal(t, 1, polls, "polls")
			assert.Equal(t, 0, releases, "cleanup calls")
			assert.Equal(t, []NDMSPolicy{{ID: "retained"}}, d.NDMSPolicy().Policies, "rejected Run published its observation")
			assert.Empty(t, daemonRunAuditActions(d), "rejected Run wrote lifecycle audit entries")
			assert.Contains(t, logs.String(), duplicateReason, "rejected Run did not log its diagnostic")
		})
	}

	cleanupErr := errors.New("synthetic private route detail")
	for _, tc := range []struct {
		name       string
		cleanupErr error
		audits     [][3]string
	}{
		{"startup rejection with clean shutdown", nil, [][3]string{startFailed}},
		{"startup rejection with cleanup failure", cleanupErr, [][3]string{stopFailed, startFailed}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, logs := newRejectedRunFixture()
			// A refused startup must close management admission before it logs
			// the failure, not just later during the deferred cleanup.
			reported := 0
			d.log = slog.New(slog.NewJSONHandler(daemonRunLogWriter(func(line []byte) (int, error) {
				if bytes.Contains(line, []byte(startupReason)) {
					reported++
					if assert.True(t, d.mu.TryLock(), "startup error was reported while the daemon lock was held") {
						d.mu.Unlock()
						assert.EqualError(t, d.RefreshSubscription(ctx, "absent"), "daemon is not running", "subscription admission during failure report")
					}
				}
				return logs.Write(line)
			}), nil))
			updateCtx, cancelUpdate := context.WithCancelCause(ctx)
			t.Cleanup(func() { cancelUpdate(nil) })
			d.geoUpdate = &geoUpdate{ctx: updateCtx, cancel: cancelUpdate}
			releases := 0
			d.routeRelease = func() error {
				releases++
				assert.Same(t, context.Canceled, context.Cause(updateCtx), "synthetic update at route cleanup")
				assert.Equal(t, [][3]string{startFailed}, daemonRunAuditActions(d), "audit before route cleanup completes")
				return tc.cleanupErr
			}
			err := d.Run(ctx)
			assert.ErrorIs(t, err, fs.ErrInvalid, "Run startup error")
			if tc.cleanupErr != nil {
				assert.ErrorIs(t, err, cleanupErr, "Run cleanup error")
			} else {
				assert.NotErrorIs(t, err, cleanupErr, "Run unexpected cleanup error")
			}
			assert.Equal(t, 1, reported, "startup reports")
			assert.Equal(t, 1, releases, "cleanup calls")
			assert.Equal(t, tc.audits, daemonRunAuditActions(d), "lifecycle audit")
			assert.NotContains(t, logs.String(), cleanupErr.Error(), "logs disclosed raw cleanup error")
		})
	}

	t.Run("concurrent callers poll without holding admission", func(t *testing.T) {
		d, _ := newRejectedRunFixture()
		polled, releasePoll := make(chan struct{}, 2), make(chan struct{})
		d.readNDMS = func(context.Context) (ndmsSnapshot, string) {
			polled <- struct{}{}
			<-releasePoll
			return ndmsSnapshot{policies: []NDMSPolicy{{ID: "synthetic"}}}, ""
		}
		done := make(chan error, 2)
		for range 2 {
			go func() { done <- d.Run(ctx) }()
		}
		wait := time.NewTimer(3 * time.Second)
		defer wait.Stop()
	polling:
		for range 2 {
			select {
			case <-polled:
			case <-wait.C:
				assert.Fail(t, "both initial polls did not start before either was released")
				break polling
			}
		}
		close(releasePoll) // Always unblock both callers, including on failure.
		joined := time.NewTimer(3 * time.Second)
		defer joined.Stop()
		invalid, duplicate := 0, 0
		for range 2 {
			select {
			case err := <-done:
				switch {
				case errors.Is(err, fs.ErrInvalid):
					invalid++
				case err != nil && err.Error() == duplicateReason:
					duplicate++
				default:
					assert.Failf(t, "unexpected Run error", "Run = %v, want startup rejection or duplicate admission", err)
				}
			case <-joined.C:
				require.FailNow(t, "Run did not return after releasing both polls")
			}
		}
		assert.Equal(t, 1, invalid, "startup failures")
		assert.Equal(t, 1, duplicate, "duplicate rejections")
		assert.Equal(t, [][3]string{startFailed}, daemonRunAuditActions(d), "lifecycle audit")
	})
}

// The invalid basename is rejected before configstore opens a directory.
// No real discovery, runtime dependencies, or worker-bearing startup is needed.
func newRejectedRunFixture() (*Daemon, *bytes.Buffer) {
	logs := new(bytes.Buffer)
	return &Daemon{
		opt:         Options{ConfigPath: "."},
		cfg:         &model.Config{},
		log:         slog.New(slog.NewJSONHandler(logs, nil)),
		journals:    journal.NewSet(""),
		apply:       applyRuntime{memoryBaseline: debug.SetMemoryLimit(-1)},
		daemonHooks: daemonHooks{readNDMS: func(context.Context) (ndmsSnapshot, string) { return ndmsSnapshot{}, "" }},
	}, logs
}

func daemonRunAuditActions(d *Daemon) [][3]string {
	var out [][3]string
	for _, entry := range d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries {
		out = append(out, [3]string{entry.Action, entry.Result, entry.Details})
	}
	return out
}

type daemonRunLogWriter func([]byte) (int, error)

func (write daemonRunLogWriter) Write(p []byte) (int, error) { return write(p) }

func TestStartupActivationOutcomesRegression(t *testing.T) {
	firstBlocker := errors.New("saved plan rejected during preflight")
	failure := errors.New("synthetic activation failure")
	invalidTree := fmt.Errorf("saved database tree: %w", geoip.ErrInvalidTree)
	for _, tt := range []struct {
		name        string
		blocked     error
		activateErr error
		nativeNFT   bool
		enrolled    bool
		pending     bool
		cancel      bool
		wantCalls   int
		wantBlocker error
		wantFatal   error
		wantGeo     bool
	}{
		{name: "preflight blocker skips callback", blocked: firstBlocker, wantBlocker: firstBlocker},
		{name: "successful callback", wantCalls: 1},
		{name: "callback cancellation is fatal", cancel: true, wantCalls: 1, wantFatal: context.Canceled},
		{name: "wrapped invalid tree starts recovery", activateErr: invalidTree, wantCalls: 1, wantBlocker: invalidTree, wantGeo: true},
		{name: "native installation failure is recoverable", activateErr: errInstallInterception, nativeNFT: true, wantCalls: 1, wantBlocker: errInstallInterception},
		{name: "enrollment alone does not mask an unrelated failure", activateErr: failure, enrolled: true, wantCalls: 1, wantFatal: failure},
		{name: "enrolled pending plan stays recoverable", activateErr: failure, enrolled: true, pending: true, wantCalls: 1, wantBlocker: failure},
		{name: "pending plan alone does not permit recovery", activateErr: failure, pending: true, wantCalls: 1, wantFatal: failure},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &model.Config{}
			topology := &topology.Topology{}
			d := &Daemon{apply: applyRuntime{startupTopology: topology}, interceptionRuntime: interceptionRuntime{planPending: tt.pending}}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := 0
			d.mu.Lock()
			defer d.mu.Unlock()
			blocker, fatal := d.tryStartupActivationLocked(ctx, cfg, tt.nativeNFT, tt.enrolled, tt.blocked,
				func(gotCtx context.Context, gotCfg *model.Config) error {
					calls++
					assert.True(t, gotCtx == ctx, "activation did not receive the original context")
					assert.Same(t, cfg, gotCfg, "activation did not receive the original configuration")
					assert.True(t, d.apply.startingInterception, "activation did not own the pending startup interception during the callback")
					assert.Same(t, topology, d.apply.startupTopology, "activation did not own the pending startup topology during the callback")
					if tt.cancel {
						cancel()
						return gotCtx.Err()
					}
					return tt.activateErr
				})
			assert.Equal(t, tt.wantBlocker, blocker, "activation blocker")
			assert.Equal(t, tt.wantFatal, fatal, "activation fatal error")
			assert.Equal(t, tt.wantCalls, calls, "activation callback count")
			assert.False(t, d.apply.startingInterception, "activation left interception ownership behind")
			assert.Nil(t, d.apply.startupTopology, "activation left startup topology ownership behind")
			assert.Equal(t, tt.wantGeo, d.apply.startupGeoRecovery, "startup geo recovery state")
			assert.Equal(t, tt.pending, d.planPending, "plan pending state")
		})
	}
}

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
		assert.Fail(t, "startup called activation despite failed preflight")
		return nil
	})
	d.mu.Unlock()

	require.NoError(t, err, "startup should enter management-only mode")
	require.NotNil(t, blocked, "startup should enter management-only mode")
	assert.Contains(t, lastAudit(t, d, "Start keenProxy without interception"), "target_not_registered",
		"startup audit lost the first blocker")
	statuses := d.NativeSRSStatuses()
	if assert.Len(t, statuses, 1, "startup hid missing rule-set recovery: %+v", statuses) {
		assert.True(t, statuses[0].RecoveryRequired)
		assert.Empty(t, statuses[0].ActiveDigest)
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
	d.opt.OnStartupBlocked = func() { assert.Fail(t, "reported readiness for an unrelated activation failure") }
	failure := errors.New("DNS listener unavailable")

	d.mu.Lock()
	blocked, err := d.startLocked(t.Context(), func(context.Context, *model.Config) error {
		return failure
	})
	d.mu.Unlock()

	require.Nil(t, blocked, "startup should return fatal activation cause")
	require.ErrorIs(t, err, failure, "startup should return fatal activation cause")
	require.Nil(t, d.Config(), "startup should not publish configuration")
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
			d.opt.OnStartupBlocked = func() { assert.Fail(t, "reported management readiness after cancellation") }
			d.opt.OnStartupActive = func() { assert.Fail(t, "reported active readiness after cancellation") }
			t.Cleanup(d.shutdown)

			d.mu.Lock()
			blocked, err := d.startLocked(ctx, func(context.Context, *model.Config) error {
				cancel()
				return fmt.Errorf("saved plan rejected: %w", compile.ErrIngressRuleBudget)
			})
			d.mu.Unlock()

			require.Nil(t, blocked, "canceled startup should not enter blocked mode")
			require.ErrorIs(t, err, tc.detachErr, "canceled startup cleanup error")
			require.Nil(t, d.Config(), "canceled startup should not publish configuration")
			assert.Equal(t, tc.detachErr != nil, firewall.jumps[stale], "residual UDP jump presence")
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
