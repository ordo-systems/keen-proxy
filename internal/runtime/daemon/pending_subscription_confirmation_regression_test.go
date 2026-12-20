package daemon

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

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
			if err == nil || errors.Is(err, ErrStaleRevision) != tc.stale || !strings.HasSuffix(err.Error(), tc.diagnostic) {
				t.Fatalf("confirmation error = %v, want stale=%v and diagnostic %q", err, tc.stale, tc.diagnostic)
			}
			if !reflect.DeepEqual(d.Config(), beforeConfig) || !reflect.DeepEqual(d.Status(t.Context()), beforeStatus) {
				t.Fatal("rejected confirmation changed the applied configuration or status")
			}
		})
	}

	checkConsumed := func(t *testing.T, d *Daemon, before *model.Config) {
		t.Helper()
		status := d.Status(t.Context())
		feed, ok := status.Subscriptions["feed"]
		if !ok {
			t.Fatal("subscription feed disappeared after confirmation")
		}
		if !reflect.DeepEqual(feed.Members, []string{"feed-m-one"}) || feed.Active != "feed-m-one" {
			t.Fatalf("confirmation changed the runtime subscription: members=%v active=%q, want [feed-m-one] and %q", feed.Members, feed.Active, "feed-m-one")
		}
		if feed.Pending || feed.PendingRevision != "" || !feed.PendingSince.IsZero() || feed.PendingReason != "" {
			t.Fatalf("unchanged list must be consumed without leaving pending metadata: %+v", feed)
		}
		if !reflect.DeepEqual(d.Config(), before) || status.ConfigRevision != configToken || status.SavePending || feed.Error != "" {
			t.Fatalf("unchanged list must not apply, schedule a save, or publish a failure: %+v", feed)
		}
	}

	t.Run("unchanged list with canceled request", func(t *testing.T) {
		d := fixture()
		before := d.Config()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := d.ApplyPendingSubscription(ctx, "feed", configToken, pendingToken); err != nil {
			t.Fatalf("unchanged list should be consumed without activation: %v", err)
		}
		checkConsumed(t, d, before)
		if err := d.ApplyPendingSubscription(t.Context(), "feed", configToken, pendingToken); !errors.Is(err, ErrStaleRevision) {
			t.Fatalf("used confirmation must be stale: %v", err)
		}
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
					t.Errorf("unexpected confirmation error: %v", err)
				}
			case <-timer.C:
				t.Fatal("concurrent confirmations did not complete")
			}
		}
		if accepted != 1 || stale != 1 {
			t.Fatalf("same revision accepted %d times and rejected as stale %d times, want one of each", accepted, stale)
		}
		checkConsumed(t, d, before)
	})
}
