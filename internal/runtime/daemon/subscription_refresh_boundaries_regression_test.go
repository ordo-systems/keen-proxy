package daemon

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription"
	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription/members"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSubscriptionRefreshAdmission(t *testing.T) {
	const invalidURL = "unsupported://synthetic.invalid/opaque-marker"
	for _, tt := range []struct {
		name, id, want        string
		noConfig, closed      bool
		disabled, wantFailure bool
	}{
		{name: "not started", id: "feed", noConfig: true, want: "daemon is not running"},
		{name: "closed before disabled", id: "feed", closed: true, disabled: true, want: "daemon is not running"},
		{name: "unknown feed", id: "absent", want: `unknown subscription "absent"`},
		{name: "disabled feed", id: "feed", disabled: true, want: `subscription "feed" is disabled`},
		{name: "bad URL", id: "feed", wantFailure: true, want: "subscription URL must be http:// or https://"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := refreshBoundaryDaemon(invalidURL)
			d.closed, d.cfg.Subscriptions[0].Disabled = tt.closed, tt.disabled
			if tt.noConfig {
				d.cfg = nil
			}
			start := time.Now()
			err := d.RefreshSubscription(t.Context(), tt.id)
			require.EqualError(t, err, tt.want)
			if !tt.wantFailure {
				require.Empty(t, d.subscriptions.subs, "admission rejection published feed state")
				require.Empty(t, d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries, "admission rejection published a refresh failure")
				return
			}
			info := d.Status(t.Context()).Subscriptions["feed"]
			st := d.subscriptions.subs["feed"]
			require.Equal(t, tt.want, info.Error, "bad URL did not publish only the safe failure: %+v", info)
			require.False(t, info.LastCheck.Before(start), "bad URL did not publish only the safe failure: %+v", info)
			require.True(t, info.LastUpdated.IsZero(), "bad URL did not publish only the safe failure: %+v", info)
			require.False(t, info.Pending, "bad URL did not publish only the safe failure: %+v", info)
			require.Equal(t, 1, st.failures, "bad URL must release the fetch slot and back off its next fetch")
			require.False(t, st.nextRetry.Before(info.LastCheck.Add(30*time.Second)), "bad URL must release the fetch slot and back off its next fetch")
			require.Nil(t, st.cancelFetch, "bad URL must release the fetch slot and back off its next fetch")
			assertRefreshBoundaryAudit(t, d, "Subscription refresh failed", tt.want)
		})
	}
}

func TestSubscriptionRefreshCancellation(t *testing.T) {
	const wait = 2 * time.Second
	for _, action := range []string{"request canceled", "source replaced", "daemon closed"} {
		t.Run(action, func(t *testing.T) {
			// TEST-NET-2 is a numeric literal denied before DNS or the dialer,
			// even if a mutant erroneously continues into HTTP transport.
			d := refreshBoundaryDaemon("https://198.51.100.15/synthetic")
			lastUpdated := time.Unix(100, 0)
			st := d.subStateLocked("feed")
			st.lastUpdated = lastUpdated
			st.pending = &pendingSubscriptionUpdate{revision: "operator-token", since: lastUpdated.Add(time.Second), reason: "periodic"}
			parent, cancel := context.WithCancel(t.Context())
			entered, resume := make(chan struct{}), make(chan struct{})
			release := sync.OnceFunc(func() { close(resume) })
			ctx := refreshBoundaryContext{Context: parent, atDeadline: sync.OnceFunc(func() {
				close(entered)
				<-resume
			})}
			done := make(chan struct{})
			var competingDone chan struct{}
			t.Cleanup(func() {
				cancel()
				release()
				timer := time.NewTimer(wait)
				defer timer.Stop()
				for _, refreshDone := range []chan struct{}{done, competingDone} {
					if refreshDone == nil {
						continue
					}
					select {
					case <-refreshDone:
					case <-timer.C:
						assert.Fail(t, "refresh workers did not finish during cleanup")
						return
					}
				}
			})
			var err error
			go func() {
				defer close(done)
				err = d.RefreshSubscription(ctx, "feed")
			}()
			select {
			case <-entered:
			case <-done:
				require.FailNowf(t, "refresh returned before preparing fetch context", "%v", err)
			case <-time.After(wait):
				require.FailNow(t, "refresh did not reach the fetch barrier")
			}
			competingDone = make(chan struct{})
			var competingErr error
			go func() {
				defer close(competingDone)
				competingErr = d.RefreshSubscription(parent, "feed")
			}()
			select {
			case <-competingDone:
				require.EqualError(t, competingErr, `subscription "feed" is already refreshing`)
			case <-time.After(wait):
				require.FailNow(t, "concurrent refresh blocked while the first refresh was paused")
			}
			require.True(t, d.mu.TryLock(), "daemon lock is not available after the competing refresh returned")
			sourceCanceled := false
			switch action {
			case "source replaced":
				originalCancel := st.cancelFetch
				st.cancelFetch = func() {
					sourceCanceled = true
					originalCancel()
				}
				// Replace and then restore the URL, leaving the old state stale
				// even though its URL and settings again match.
				previous := d.cfg
				replacement := previous.Clone()
				replacement.Subscriptions[0].URL += "/replaced"
				d.cfg = replacement
				d.syncSubscriptionSourcesLocked(previous, replacement)
				d.cfg = previous
				d.syncSubscriptionSourcesLocked(replacement, previous)
			case "daemon closed":
				d.closed = true
				cancel()
			default:
				cancel()
			}
			d.mu.Unlock()
			release()
			select {
			case <-done:
			case <-time.After(wait):
				require.FailNow(t, "refresh did not finish after releasing the fetch barrier")
			}
			require.True(t, d.mu.TryLock(), "refresh returned without releasing the daemon lock")
			d.mu.Unlock()
			info := d.Status(t.Context()).Subscriptions["feed"]
			switch action {
			case "request canceled":
				const want = "subscription download canceled"
				require.EqualError(t, err, want, "status = %+v", info)
				require.Equal(t, want, info.Error, "status = %+v", info)
				require.False(t, info.LastCheck.IsZero(), "status = %+v", info)
				require.True(t, info.Pending, "request cancellation disturbed pending/live status or left a fetch in progress: %+v", info)
				require.Equal(t, "operator-token", info.PendingRevision, "request cancellation disturbed pending/live status or left a fetch in progress: %+v", info)
				require.Equal(t, lastUpdated, info.LastUpdated, "request cancellation disturbed pending/live status or left a fetch in progress: %+v", info)
				require.Nil(t, st.cancelFetch, "request cancellation disturbed pending/live status or left a fetch in progress: %+v", info)
				assertRefreshBoundaryAudit(t, d, "Subscription refresh failed", want)
			default:
				require.ErrorIs(t, err, ErrStaleRevision, "stale result displaced current status: status=%+v", info)
				require.True(t, info.LastCheck.IsZero(), "stale result displaced current status: status=%+v", info)
				require.Empty(t, info.Error, "stale result displaced current status: status=%+v", info)
				if action == "source replaced" {
					require.True(t, sourceCanceled, "replaced source was not canceled and discarded: status=%+v", info)
					require.False(t, info.Pending, "replaced source was not canceled and discarded: status=%+v", info)
					require.True(t, info.LastUpdated.IsZero(), "replaced source was not canceled and discarded: status=%+v", info)
				}
				require.Empty(t, d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries, "stale refresh was audited as a download failure")
			}
			require.Equal(t, []string{"feed-m-a", "feed-m-b"}, d.Config().SubscriptionMembers("feed"), "canceled refresh changed the live list")
		})
	}
}

// Pause before the HTTP request is constructed, while the real fetch owns the
// in-flight slot and the daemon lock must remain free for another operation.
type refreshBoundaryContext struct {
	context.Context
	atDeadline func()
}

func (c refreshBoundaryContext) Deadline() (time.Time, bool) {
	c.atDeadline()
	return c.Context.Deadline()
}

func TestSubscriptionRefreshFeedBoundaries(t *testing.T) {
	d := refreshBoundaryDaemon("https://example.invalid/feed")
	servers, err := subscription.Parse([]byte("provider notice\n" + linkA + "\nunsupported://synthetic\n" + linkA))
	require.NoError(t, err, "mixed feed did not retain only the supported profile")
	require.Len(t, servers, 1, "mixed feed did not retain only the supported profile: %+v", servers)
	require.Equal(t, "A", servers[0].Name, "mixed feed did not retain only the supported profile: %+v", servers)
	require.Equal(t, linkA, servers[0].Link, "mixed feed did not retain only the supported profile: %+v", servers)
	next, changed := members.Refresh(d.cfg, "feed", servers)
	require.True(t, changed, "partial feed should stage the removal of its unreadable member")
	require.Equal(t, []string{"feed-m-a"}, next.SubscriptionMembers("feed"), "partial feed should stage the removal of its unreadable member")
	require.Equal(t, []string{"feed-m-a", "feed-m-b"}, d.Config().SubscriptionMembers("feed"), "staging mutated the last-known-good live list")
	parsed, err := subscription.Parse([]byte("unsupported://synthetic"))
	require.Error(t, err, "unreadable feed must be rejected without exposing raw input")
	require.Empty(t, parsed, "unreadable feed must be rejected without exposing raw input")
	require.NotContains(t, err.Error(), "synthetic", "unreadable feed must be rejected without exposing raw input")
}

func TestSubscriptionRefreshCompileRejection(t *testing.T) {
	d := refreshBoundaryDaemon("https://example.invalid/feed")
	// Saved legacy links can pass model validation but fail compilation.
	// Use a synthetic legacy link outside the feed to force that boundary
	// before any engine call, independently of the parser's accepted subset.
	d.cfg.Connections[0].Link = "trojan://placeholder@example.invalid:443?synthetic-marker=%zz"
	require.NoError(t, d.cfg.Validate(), "legacy fixture must reach compilation")
	st := d.subStateLocked("feed")
	since, updated := time.Unix(200, 0), time.Unix(100, 0)
	st.pending = &pendingSubscriptionUpdate{
		servers: parseServers(t, linkA), since: since, reason: "periodic", revision: "operator-token",
	}
	st.lastUpdated = updated
	st.nextApplyRetry = time.Now().Add(time.Hour)

	before := d.Status(t.Context()).Subscriptions["feed"]
	d.mu.Lock()
	deferred := d.applyPendingLocked(t.Context(), "feed", false)
	d.mu.Unlock()
	require.NoError(t, deferred, "automatic activation should honor apply backoff")
	require.ErrorIs(t, d.ApplyPendingSubscription(t.Context(), "feed", "config-v1", "stale-token"), ErrStaleRevision, "old token must not authorize activation")
	current := d.Status(t.Context()).Subscriptions["feed"]
	require.True(t, current.Pending, "automatic backoff or stale authorization lost the current staging: %+v", current)
	require.Equal(t, "operator-token", current.PendingRevision, "automatic backoff or stale authorization lost the current staging: %+v", current)
	require.Equal(t, since, current.PendingSince, "automatic backoff or stale authorization lost the current staging: %+v", current)
	require.Equal(t, updated, current.LastUpdated, "automatic backoff or stale authorization lost the current staging: %+v", current)
	require.Equal(t, before.Error, current.Error, "automatic backoff or stale authorization lost the current staging: %+v", current)
	err := d.ApplyPendingSubscription(t.Context(), "feed", "config-v1", "operator-token")
	const want = "invalid subscription revision: the refreshed server list does not compile"
	require.ErrorIs(t, err, errInvalidRevision, "compile rejection must return a generic diagnostic")
	require.EqualError(t, err, want, "compile rejection must return a generic diagnostic")
	info := d.Status(t.Context()).Subscriptions["feed"]
	require.Equal(t, want, info.Error, "compile rejection must preserve live service and publish a safe diagnostic: %+v", info)
	require.False(t, info.Pending, "compile rejection must preserve live service and publish a safe diagnostic: %+v", info)
	require.Empty(t, info.PendingRevision, "compile rejection must preserve live service and publish a safe diagnostic: %+v", info)
	require.Equal(t, updated, info.LastUpdated, "compile rejection must preserve live service and publish a safe diagnostic: %+v", info)
	require.Equal(t, []string{"feed-m-a", "feed-m-b"}, info.Members, "compile rejection must preserve live service and publish a safe diagnostic: %+v", info)
	cfg := d.Config()
	require.Equal(t, "config-v1", cfg.Revision, "compile rejection changed the applied configuration")
	require.Equal(t, []string{"feed-m-a", "feed-m-b"}, cfg.SubscriptionMembers("feed"), "compile rejection changed the applied configuration")
	assertRefreshBoundaryAudit(t, d, "Subscription update rejected", want)
}

func refreshBoundaryDaemon(url string) *Daemon {
	cfg := stageConfig()
	cfg.Revision = "config-v1"
	cfg.Subscriptions[0].URL = url
	cfg.Connections = append(cfg.Connections,
		model.Connection{ID: "feed-m-a", Name: "A", Type: model.ConnLink, Link: linkA, Subscription: "feed"},
		model.Connection{ID: "feed-m-b", Name: "B", Type: model.ConnLink, Link: linkB, Subscription: "feed"},
	)
	return &Daemon{
		cfg: cfg,
		subscriptions: subscriptionRuntime{
			subs:      make(map[string]*subState),
			subChains: []compile.SubscriptionChain{{ID: "feed", Members: []string{"feed-m-a", "feed-m-b"}}},
		},
		journals: journal.Set{journal.Audit: journal.New(journal.Options{})},
	}
}

func assertRefreshBoundaryAudit(t *testing.T, d *Daemon, action, details string) {
	t.Helper()
	entries := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
	require.Len(t, entries, 1, "expected one safe subscription audit entry, got %+v", entries)
	require.Equal(t, "subscription", entries[0].Actor, "expected one safe subscription audit entry, got %+v", entries)
	require.Equal(t, "feed", entries[0].Target, "expected one safe subscription audit entry, got %+v", entries)
	require.Equal(t, action, entries[0].Action, "expected one safe subscription audit entry, got %+v", entries)
	require.Equal(t, "error", entries[0].Result, "expected one safe subscription audit entry, got %+v", entries)
	require.Equal(t, details, entries[0].Details, "expected one safe subscription audit entry, got %+v", entries)
}
