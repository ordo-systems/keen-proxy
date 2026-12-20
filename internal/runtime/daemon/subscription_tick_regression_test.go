package daemon

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func subscriptionTickFixture(t *testing.T, ids ...string) *Daemon {
	dir := t.TempDir()
	d := New(Options{ConfigPath: filepath.Join(dir, "config.yaml"), RuleSetDir: dir, ARPPath: filepath.Join(dir, "arp")})
	d.cfg = &model.Config{Failover: model.Failover{DownAfter: 30}}
	for _, id := range ids {
		// The production fetcher rejects this scheme before creating a client
		// or reaching DNS or a transport, including on unexpected attempts.
		d.cfg.Subscriptions = append(d.cfg.Subscriptions, model.Subscription{
			ID: id, URL: "offline://fixture", Mode: model.SubscriptionAuto, RefreshInterval: 3600,
		})
		d.subscriptions.subs[id] = &subState{}
	}
	return d
}

func requireSubscriptionTickAudit(t *testing.T, d *Daemon, want ...string) {
	t.Helper()
	entries := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
	var got []string
	for _, e := range slices.Backward(entries) {
		got = append(got, e.Actor+"/"+e.Target+"/"+e.Result)
	}
	if len(want) == 0 {
		assert.Empty(t, got, "tick audit (oldest first)")
		return
	}
	assert.Equal(t, want, got, "tick audit (oldest first)")
}

func TestSubscriptionTickEligibility(t *testing.T) {
	for _, tt := range []struct {
		name        string
		hasMember   bool
		edit        func(*Daemon, *model.Subscription, *subState, time.Time)
		wantAttempt bool
	}{
		{name: "initial list without autoupdate", wantAttempt: true},
		{name: "disabled feed", edit: func(_ *Daemon, s *model.Subscription, _ *subState, _ time.Time) {
			s.Disabled = true
		}},
		{name: "in-flight initial list", edit: func(_ *Daemon, _ *model.Subscription, st *subState, _ time.Time) {
			st.cancelFetch = func() {}
		}},
		{name: "fetch retry is still in backoff", edit: func(_ *Daemon, _ *model.Subscription, st *subState, now time.Time) {
			st.nextRetry = now.Add(time.Nanosecond)
		}},
		{name: "fetch retry at its deadline", wantAttempt: true, edit: func(_ *Daemon, _ *model.Subscription, st *subState, now time.Time) {
			st.nextRetry = now
		}},
		{name: "only disabled members still count as initialized", hasMember: true, edit: func(d *Daemon, _ *model.Subscription, _ *subState, _ time.Time) {
			d.cfg.Connections[0].Disabled = true
		}},
		{name: "staged initial list without autoupdate", edit: func(_ *Daemon, _ *model.Subscription, st *subState, now time.Time) {
			st.pending, st.nextApplyRetry = &pendingSubscriptionUpdate{}, now.Add(time.Hour)
		}},
		{name: "periodic refresh despite apply backoff", wantAttempt: true, edit: func(_ *Daemon, s *model.Subscription, st *subState, now time.Time) {
			s.AutoUpdate = true
			st.pending, st.nextApplyRetry = &pendingSubscriptionUpdate{}, now.Add(time.Hour)
		}},
		{name: "first periodic check", hasMember: true, wantAttempt: true, edit: func(_ *Daemon, s *model.Subscription, _ *subState, _ time.Time) {
			s.AutoUpdate = true
		}},
		{name: "before periodic deadline", hasMember: true, edit: func(_ *Daemon, s *model.Subscription, st *subState, now time.Time) {
			s.AutoUpdate, st.lastCheck = true, now.Add(-time.Hour+time.Nanosecond)
		}},
		{name: "at periodic deadline", hasMember: true, wantAttempt: true, edit: func(_ *Daemon, s *model.Subscription, st *subState, now time.Time) {
			s.AutoUpdate, st.lastCheck = true, now.Add(-time.Hour)
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := subscriptionTickFixture(t, "feed")
				if tt.hasMember {
					d.cfg.Connections = []model.Connection{{ID: "member", Subscription: "feed"}}
				}
				if tt.edit != nil {
					tt.edit(d, &d.cfg.Subscriptions[0], d.subscriptions.subs["feed"], time.Now())
				}
				d.subscriptionTick(t.Context())
				if tt.wantAttempt {
					requireSubscriptionTickAudit(t, d, "subscription/feed/error")
				} else {
					requireSubscriptionTickAudit(t, d)
				}
			})
		})
	}
}

func TestSubscriptionTickStoredTargetCooldown(t *testing.T) {
	for _, tt := range []struct {
		name     string
		client   bool
		network  bool
		noAuto   bool
		oneUp    bool
		wantsRun bool
	}{
		{name: "only a stored off-client target", client: true, wantsRun: true},
		{name: "only a stored split-network target", network: true, wantsRun: true},
		{name: "no configured target"},
		{name: "autoupdate disabled", client: true, noAuto: true},
		{name: "one member healthy", network: true, oneUp: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := subscriptionTickFixture(t, "feed")
				d.cfg.Subscriptions[0].AutoUpdate = !tt.noAuto
				d.cfg.Connections = []model.Connection{
					{ID: "first", Subscription: "feed"}, {ID: "second", Subscription: "feed"},
				}
				if tt.client {
					d.cfg.Clients = []model.Client{{Mode: model.ModeOff, Target: "feed"}}
				}
				if tt.network {
					d.cfg.Networks = []model.Network{{Mode: model.ModeSplit, Target: "feed"}}
				}
				now := time.Now()
				d.subscriptions.subs["feed"].lastCheck = now
				d.failover.health["first"] = &health{known: true, since: now.Add(-30 * time.Second)}
				d.failover.health["second"] = &health{known: true, since: now.Add(-30*time.Second + time.Nanosecond), ok: tt.oneUp}
				d.subscriptionTick(t.Context()) // Just short of sustained failure.
				requireSubscriptionTickAudit(t, d)
				time.Sleep(time.Nanosecond)
				d.subscriptionTick(t.Context())
				if !tt.wantsRun {
					requireSubscriptionTickAudit(t, d)
					return
				}
				const failed = "subscription/feed/error"
				requireSubscriptionTickAudit(t, d, failed)
				// The first failed attempt's retry delay (30s) has expired by
				// now, but it does not shorten the one-minute health cooldown.
				time.Sleep(time.Minute - time.Nanosecond)
				d.subscriptionTick(t.Context())
				requireSubscriptionTickAudit(t, d, failed)
				time.Sleep(time.Nanosecond)
				d.subscriptionTick(t.Context())
				requireSubscriptionTickAudit(t, d, failed, failed)
			})
		})
	}
	t.Run("periodic schedule takes precedence over health cooldown", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			d := subscriptionTickFixture(t, "feed")
			d.cfg.Subscriptions[0].AutoUpdate = true
			d.cfg.Clients = []model.Client{{Mode: model.ModeOff, Target: "feed"}}
			d.cfg.Connections = []model.Connection{{ID: "member", Subscription: "feed"}}
			now := time.Now()
			d.subscriptions.subs["feed"].lastCheck = now.Add(-time.Hour)
			d.failover.health["member"] = &health{known: true, since: now.Add(-time.Minute)}
			d.subscriptionTick(t.Context())
			const failed = "subscription/feed/error"
			requireSubscriptionTickAudit(t, d, failed)
			// Periodic refresh was due as well as health refresh, but it does
			// not reserve the health cooldown. Only fetch backoff applies.
			time.Sleep(30 * time.Second)
			d.subscriptionTick(t.Context())
			requireSubscriptionTickAudit(t, d, failed, failed)
		})
	})
}

func TestSubscriptionTickOrder(t *testing.T) {
	d := subscriptionTickFixture(t, "zulu", "staged", "alpha")
	retired := filepath.Join(d.opt.RuleSetDir, compile.FullClientRuleSetFilename("removed"))
	require.NoError(t, os.WriteFile(retired, []byte("{}"), 0o600))
	d.apply.retiredTags = map[string]bool{"removed": true}
	d.apply.unsaved = d.cfg
	d.saveConfig = func(path string, cfg *model.Config) error {
		if d.mu.TryLock() {
			d.mu.Unlock()
			assert.Fail(t, "persistence retry ran without the daemon lock")
		}
		_, err := os.Stat(retired)
		assert.NoError(t, err, "retirement ran before persistence retry")
		requireSubscriptionTickAudit(t, d)
		return os.WriteFile(path, []byte(cfg.Subscriptions[0].ID), 0o600)
	}
	// This deliberately invalid configuration guarantees rejection of the
	// changed staged list before activation can touch any runtime resources.
	d.cfg.Subscriptions[1].AutoUpdate = true
	d.subscriptions.subs["staged"].pending = &pendingSubscriptionUpdate{servers: parseServers(t, linkA), reason: "periodic"}
	d.subscriptionTick(t.Context())
	_, err := os.Stat(retired)
	assert.ErrorIs(t, err, os.ErrNotExist, "retired rule file was not removed")
	got, err := os.ReadFile(d.opt.ConfigPath)
	if assert.NoError(t, err, "deferred persistence did not complete") {
		assert.Equal(t, "zulu", string(got), "deferred persistence did not complete")
	}
	// The staged revision is rejected before downloads begin. Its new fetch
	// backoff keeps it out of the due batch; remaining feeds keep config order.
	requireSubscriptionTickAudit(t, d, "system/config/ok", "subscription/staged/error", "subscription/zulu/error", "subscription/alpha/error")
}

func TestSubscriptionTickInactive(t *testing.T) {
	for _, state := range []string{"canceled", "unconfigured", "startup blocked", "closed"} {
		t.Run(state, func(t *testing.T) {
			d := subscriptionTickFixture(t, "feed")
			d.apply.unsaved = d.cfg
			d.saveConfig = func(string, *model.Config) error {
				assert.Fail(t, "inactive tick retried persistence")
				return errors.New("unexpected save")
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch state {
			case "canceled":
				cancel()
			case "unconfigured":
				d.cfg = nil
			case "startup blocked":
				d.apply.startupBlocked = make(chan struct{})
			case "closed":
				d.closed = true
			}
			d.subscriptionTick(ctx)
			requireSubscriptionTickAudit(t, d)
			require.True(t, d.mu.TryLock(), "inactive tick left the daemon locked")
			d.mu.Unlock()
		})
	}
}

// refreshEnteredContext signals when refresh creates its cancellable child,
// so the test can wait for the first refresh without timing guesses.
type refreshEnteredContext struct {
	context.Context
	once    sync.Once
	entered chan struct{}
}

func (c *refreshEnteredContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.entered) })
	return c.Context.Done()
}

func TestSubscriptionTickCancellation(t *testing.T) {
	d := subscriptionTickFixture(t, "first", "later")
	d.cfg.Subscriptions[0].SendHWID = true
	// A malformed private HWID file lets the first refresh reach the storage
	// boundary and fail without generating or reading any real identity.
	require.NoError(t, os.WriteFile(d.opt.ConfigPath+".installation-secret", []byte("fixture"), 0o600))
	parent, cancel := context.WithCancel(t.Context())
	ctx := &refreshEnteredContext{Context: parent, entered: make(chan struct{})}
	d.subscriptions.installationSecretMu.Lock()
	release := sync.OnceFunc(d.subscriptions.installationSecretMu.Unlock)
	done := make(chan struct{})
	var lockAvailable chan struct{}
	// Unblock and join both workers before TempDir cleanup, even when an
	// earlier assertion exits the test. The normal path shares this join.
	finish := sync.OnceValue(func() bool {
		cancel()
		release()
		tickDone, probeDone := done, lockAvailable
		limit := time.NewTimer(2 * time.Second)
		defer limit.Stop()
		for tickDone != nil || probeDone != nil {
			select {
			case <-tickDone:
				tickDone = nil
			case <-probeDone:
				probeDone = nil
			case <-limit.C:
				assert.Failf(t, "timed out joining subscription tick workers", "tick pending: %t, lock probe pending: %t", tickDone != nil, probeDone != nil)
				return false
			}
		}
		return true
	})
	defer finish()
	go func() {
		defer close(done)
		d.subscriptionTick(ctx)
	}()
	await := func(ch <-chan struct{}, event string) bool {
		t.Helper()
		select {
		case <-ch:
			return true
		case <-time.After(2 * time.Second):
			assert.Failf(t, "timed out waiting", "waiting for %s", event)
			return false
		}
	}
	if !await(ctx.entered, "first scheduled refresh") {
		return
	}
	lockAvailable = make(chan struct{})
	go func() {
		d.mu.Lock()
		d.mu.Unlock() //nolint:staticcheck // SA2001: intentional lock acquisition probe verifying d.mu is not held during stalled refresh
		close(lockAvailable)
	}()
	if !await(lockAvailable, "daemon lock during a stalled refresh") {
		return
	}
	requireSubscriptionTickAudit(t, d)
	if finish() {
		requireSubscriptionTickAudit(t, d, "subscription/first/error")
		d.subscriptionTick(t.Context())
		requireSubscriptionTickAudit(t, d, "subscription/first/error", "subscription/later/error")
	}
}
