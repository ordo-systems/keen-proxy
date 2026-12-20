package daemon

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"runtime/debug"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
				assert.Equal(t, context.Canceled, context.Cause(updateCtx), "synthetic update at route cleanup")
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
