package daemon

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/geoip"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

func TestGeoActivationRetryRegression(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	future := now.Add(time.Minute)
	secondBackoff := now.Add(20 * time.Minute)
	for _, tt := range []struct {
		name         string
		manual       bool
		deadline     time.Time
		wantFailures int
		wantDeadline time.Time
		wantError    string
	}{
		{name: "automatic before deadline", deadline: future, wantFailures: 1, wantDeadline: future},
		{name: "automatic at deadline", deadline: now, wantFailures: 2, wantDeadline: secondBackoff},
		{
			name: "manual before deadline", manual: true, deadline: future,
			wantFailures: 2, wantDeadline: secondBackoff,
			wantError: "activate saved configuration: context canceled",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &model.Config{Groups: []model.Group{{Countries: []string{"FI"}}}}
			d := &Daemon{
				cfg:                cfg,
				log:                slog.New(slog.DiscardHandler),
				startupBlocked:     make(chan struct{}),
				startupGeoRecovery: true,
				geoStore:           &geoip.Store{Now: func() time.Time { return now }},
				geo:                geoState{activationFailures: 1, activationNext: tt.deadline},
			}
			// A canceled activation stops at Apply admission before any runtime operations.
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			d.mu.Lock()
			defer d.mu.Unlock()
			err := d.retryGeoActivationLocked(ctx, tt.manual)
			if tt.wantError == "" {
				if err != nil {
					t.Errorf("activation retry error = %v, want nil", err)
				}
			} else if !errors.Is(err, context.Canceled) || err.Error() != tt.wantError {
				t.Errorf("activation retry error = %v, want %q wrapping context.Canceled", err, tt.wantError)
			}
			if d.geo.activationFailures != tt.wantFailures || !d.geo.activationNext.Equal(tt.wantDeadline) {
				t.Errorf("activation retry state = (%d, %s), want (%d, %s)",
					d.geo.activationFailures, d.geo.activationNext, tt.wantFailures, tt.wantDeadline)
			}
			if d.cfg != cfg || !d.startupGeoRecovery || d.startupBlocked == nil {
				t.Error("failed or skipped retry must leave saved recovery pending")
			}
		})
	}
}
