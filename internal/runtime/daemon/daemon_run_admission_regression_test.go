package daemon

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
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
				if got != ctx {
					t.Error("initial poll did not receive the caller's context")
				}
				return ndmsSnapshot{policies: []NDMSPolicy{{ID: "rejected"}}}, ""
			}
			d.routeRelease = func() error { releases++; return nil }
			if err := d.Run(ctx); err == nil || err.Error() != duplicateReason {
				t.Errorf("Run = %v, want %q", err, duplicateReason)
			}
			if polls != 1 || releases != 0 {
				t.Errorf("polls = %d, cleanup calls = %d, want 1 and 0", polls, releases)
			}
			if got := d.NDMSPolicy().Policies; !slices.Equal(got, []NDMSPolicy{{ID: "retained"}}) {
				t.Errorf("rejected Run published its observation: %+v", got)
			}
			if audits := daemonRunAuditActions(d); len(audits) != 0 {
				t.Errorf("rejected Run wrote lifecycle audit entries: %v", audits)
			}
			if !strings.Contains(logs.String(), duplicateReason) {
				t.Errorf("rejected Run did not log its diagnostic: %s", logs)
			}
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
					if !d.mu.TryLock() {
						t.Error("startup error was reported while the daemon lock was held")
					} else {
						d.mu.Unlock()
						err := d.RefreshSubscription(ctx, "absent")
						if err == nil || err.Error() != "daemon is not running" {
							t.Errorf("subscription admission during failure report = %v, want daemon closed", err)
						}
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
				if cause := context.Cause(updateCtx); cause != context.Canceled {
					t.Errorf("synthetic update at route cleanup has cause %v, want canceled", cause)
				}
				if got := daemonRunAuditActions(d); !slices.Equal(got, [][3]string{startFailed}) {
					t.Errorf("audit before route cleanup completes = %v, want only startup failure", got)
				}
				return tc.cleanupErr
			}
			err := d.Run(ctx)
			if !errors.Is(err, fs.ErrInvalid) || errors.Is(err, cleanupErr) != (tc.cleanupErr != nil) {
				t.Errorf("Run = %v, want invalid startup and cleanup error %v", err, tc.cleanupErr)
			}
			if reported != 1 || releases != 1 {
				t.Errorf("startup reports = %d, cleanup calls = %d, want one each", reported, releases)
			}
			if got := daemonRunAuditActions(d); !slices.Equal(got, tc.audits) {
				t.Errorf("lifecycle audit = %v, want %v", got, tc.audits)
			}
			if strings.Contains(logs.String(), cleanupErr.Error()) {
				t.Errorf("logs disclosed raw cleanup error: %s", logs)
			}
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
				t.Error("both initial polls did not start before either was released")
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
					t.Errorf("Run = %v, want startup rejection or duplicate admission", err)
				}
			case <-joined.C:
				t.Fatal("Run did not return after releasing both polls")
			}
		}
		if invalid != 1 || duplicate != 1 {
			t.Errorf("startup failures = %d, duplicate rejections = %d, want one each", invalid, duplicate)
		}
		if got := daemonRunAuditActions(d); !slices.Equal(got, [][3]string{startFailed}) {
			t.Errorf("lifecycle audit = %v, want only one startup failure", got)
		}
	})
}

// The invalid basename is rejected before configstore opens a directory.
// No real discovery, runtime dependencies, or worker-bearing startup is needed.
func newRejectedRunFixture() (*Daemon, *bytes.Buffer) {
	logs := new(bytes.Buffer)
	return &Daemon{
		opt:          Options{ConfigPath: "."},
		cfg:          &model.Config{},
		log:          slog.New(slog.NewJSONHandler(logs, nil)),
		journals:     journal.NewSet(""),
		applyRuntime: applyRuntime{memoryBaseline: debug.SetMemoryLimit(-1)},
		daemonHooks:  daemonHooks{readNDMS: func(context.Context) (ndmsSnapshot, string) { return ndmsSnapshot{}, "" }},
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
