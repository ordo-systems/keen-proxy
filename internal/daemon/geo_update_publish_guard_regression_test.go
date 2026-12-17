package daemon

import (
	"context"
	"errors"
	"testing"
)

func TestGeoUpdatePublishGuard(t *testing.T) {
	requestCause := errors.New("request stopped")
	stoppedRun, stopRun := context.WithCancelCause(t.Context())
	stopRun(errors.New("run stopped"))
	stoppedEngine, stopEngine := context.WithCancelCause(t.Context())
	stopEngine(errors.New("engine stopped"))

	for _, tt := range []struct {
		name                               string
		attemptCause                       error
		closed, runStopped, stale, stopped bool
		want                               error
	}{
		{name: "attempt cause wins", attemptCause: requestCause, closed: true, runStopped: true, stale: true, stopped: true, want: requestCause},
		{name: "shutdown beats stale attempt", closed: true, stale: true, stopped: true, want: context.Canceled},
		{name: "stopped run beats stale attempt", runStopped: true, stale: true, stopped: true, want: context.Canceled},
		{name: "replacement beats engine closure", stale: true, stopped: true, want: errGeoSuperseded},
		{name: "engine closure rejects owner", stopped: true, want: errGeoEngineClosed},
		{name: "live owner can publish"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			attempt := &geoUpdate{ctx: ctx, cancel: cancel, engineCtx: t.Context()}
			d := &Daemon{closed: tt.closed, runCtx: t.Context(), geoUpdate: attempt}
			if tt.attemptCause != nil {
				cancel(tt.attemptCause)
			}
			if tt.runStopped {
				d.runCtx = stoppedRun
			}
			if tt.stopped {
				attempt.engineCtx = stoppedEngine
			}
			if tt.stale {
				replacement, stopReplacement := context.WithCancelCause(t.Context())
				defer stopReplacement(nil)
				d.geoUpdate = &geoUpdate{ctx: replacement, cancel: stopReplacement}
				defer func() {
					if cause := context.Cause(replacement); cause != nil {
						t.Errorf("stale publication canceled the replacement: %v", cause)
					}
				}()
			}

			commits := 0
			err := d.geoUpdateOptions(attempt, nil).Publish(func() error {
				commits++
				return nil
			})
			if err != tt.want || context.Cause(ctx) != tt.want {
				t.Errorf("Publish error = %v, attempt cause = %v; want both identical to %v", err, context.Cause(ctx), tt.want)
			}
			wantCommits := 0
			if tt.want == nil {
				wantCommits = 1
			}
			if commits != wantCommits {
				t.Errorf("commit calls = %d, want %d", commits, wantCommits)
			}
		})
	}
}
