package daemon

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/domain/stats"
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
		_, entry := d.recoverProtectedApplyFailureLocked(jump(), applyRollbackCheckpoint{previous: cfg}, true)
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
		err, entry := d.recoverProtectedApplyFailureLocked(failure, applyRollbackCheckpoint{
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
