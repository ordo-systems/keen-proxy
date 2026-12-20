package daemon

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
)

func TestPendingSubscriptionConfirmation(t *testing.T) {
	const (
		configToken   = "config-current"
		pendingToken  = "list-current"
		configMessage = "reload the panel and review the current configuration"
		listMessage   = "refresh the panel and review the current pending list"
	)
	fixture := func() *Daemon {
		const link = "trojan://synthetic@member.example.invalid:443#Member"
		cfg := &model.Config{
			Subscriptions: []model.Subscription{{ID: "feed", URL: "https://provider.example.invalid/feed", Mode: model.SubscriptionAuto}},
			Connections: []model.Connection{
				// Stop before engine validation if a regression tries to apply
				// a changed list instead of recognizing the unchanged one.
				{ID: "legacy", Type: model.ConnLink, Link: "trojan://synthetic@legacy.example.invalid:443?marker=%zz"},
				{ID: "feed-m-one", Name: "Member", Type: model.ConnLink, Link: link, Subscription: "feed"},
			},
		}
		cfg.Defaults()
		cfg.Revision = configToken
		return &Daemon{
			cfg: cfg,
			subscriptions: subscriptionRuntime{
				subChains: []compile.SubscriptionChain{{ID: "feed", Members: []string{"feed-m-one"}}},
				subs: map[string]*subState{"feed": {pending: &pendingSubscriptionUpdate{
					revision: pendingToken,
					reason:   "periodic",
					since:    time.Unix(200, 0),
					servers:  []subscription.Server{{Name: "Member", Link: link}},
				}}},
			},
		}
	}

	for _, tc := range []struct {
		name                string
		id, config, pending string
		stale               bool
		diagnostic          string
		setup               func(*Daemon)
	}{
		{"no config takes precedence", "missing", "", "", false, "daemon is not running", func(d *Daemon) { d.cfg = nil }},
		{"closed takes precedence", "missing", "", "", false, "daemon is not running", func(d *Daemon) { d.closed = true }},
		{"stale config precedes feed lookup", "missing", "config-old", "list-old", true, configMessage, nil},
		{"empty config cannot confirm", "feed", "", pendingToken, true, configMessage, func(d *Daemon) { d.cfg.Revision = "" }},
		{"unknown feed precedes list lookup", "missing", configToken, "list-old", false, `unknown subscription "missing"`, nil},
		{"no feed state", "feed", configToken, pendingToken, true, listMessage, func(d *Daemon) { delete(d.subscriptions.subs, "feed") }},
		{"nothing staged", "feed", configToken, pendingToken, true, listMessage, func(d *Daemon) { d.subscriptions.subs["feed"].pending = nil }},
		{"empty list token cannot confirm", "feed", configToken, "", true, listMessage, func(d *Daemon) { d.subscriptions.subs["feed"].pending.revision = "" }},
		{"stale list token", "feed", configToken, "list-old", true, listMessage, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := fixture()
			if tc.setup != nil {
				tc.setup(d)
			}
			beforeConfig, beforeStatus := d.Config(), d.Status(t.Context())
			err := d.ApplyPendingSubscription(t.Context(), tc.id, tc.config, tc.pending)
			require.Error(t, err, "confirmation error")
			if tc.stale {
				require.ErrorIs(t, err, ErrStaleRevision, "confirmation error")
			} else {
				require.NotErrorIs(t, err, ErrStaleRevision, "confirmation error")
			}
			require.True(t, strings.HasSuffix(err.Error(), tc.diagnostic), "confirmation error = %v, want diagnostic %q", err, tc.diagnostic)
			require.Equal(t, beforeConfig, d.Config(), "rejected confirmation changed the applied configuration")
			require.Equal(t, beforeStatus, d.Status(t.Context()), "rejected confirmation changed the status")
		})
	}

	checkConsumed := func(t *testing.T, d *Daemon, before *model.Config) {
		t.Helper()
		status := d.Status(t.Context())
		feed, ok := status.Subscriptions["feed"]
		require.True(t, ok, "subscription feed disappeared after confirmation")
		require.Equal(t, []string{"feed-m-one"}, feed.Members, "confirmation changed the runtime subscription")
		require.Equal(t, "feed-m-one", feed.Active, "confirmation changed the runtime subscription")
		require.False(t, feed.Pending, "unchanged list must be consumed without leaving pending metadata: %+v", feed)
		require.Empty(t, feed.PendingRevision, "unchanged list must be consumed without leaving pending metadata: %+v", feed)
		require.True(t, feed.PendingSince.IsZero(), "unchanged list must be consumed without leaving pending metadata: %+v", feed)
		require.Empty(t, feed.PendingReason, "unchanged list must be consumed without leaving pending metadata: %+v", feed)
		require.Equal(t, before, d.Config(), "unchanged list must not apply: %+v", feed)
		require.Equal(t, configToken, status.ConfigRevision, "unchanged list must not change revision: %+v", feed)
		require.False(t, status.SavePending, "unchanged list must not schedule a save: %+v", feed)
		require.Empty(t, feed.Error, "unchanged list must not publish a failure: %+v", feed)
	}

	t.Run("unchanged list with canceled request", func(t *testing.T) {
		d := fixture()
		before := d.Config()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		require.NoError(t, d.ApplyPendingSubscription(ctx, "feed", configToken, pendingToken), "unchanged list should be consumed without activation")
		checkConsumed(t, d, before)
		require.ErrorIs(t, d.ApplyPendingSubscription(t.Context(), "feed", configToken, pendingToken), ErrStaleRevision, "used confirmation must be stale")
	})

	t.Run("concurrent confirmation consumes list once", func(t *testing.T) {
		d := fixture()
		before := d.Config()
		ctx := t.Context()
		start := make(chan struct{})
		results := make(chan error, 2)
		for i := 0; i < cap(results); i++ {
			go func() {
				<-start
				results <- d.ApplyPendingSubscription(ctx, "feed", configToken, pendingToken)
			}()
		}
		close(start)
		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()
		accepted, stale := 0, 0
		for i := 0; i < cap(results); i++ {
			select {
			case err := <-results:
				switch {
				case err == nil:
					accepted++
				case errors.Is(err, ErrStaleRevision):
					stale++
				default:
					assert.NoError(t, err, "unexpected confirmation error")
				}
			case <-timer.C:
				require.FailNow(t, "concurrent confirmations did not complete")
			}
		}
		require.Equal(t, 1, accepted, "same revision accepted count")
		require.Equal(t, 1, stale, "same revision stale count")
		checkConsumed(t, d, before)
	})
}
