package daemon

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription"
	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription/members"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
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
			if err == nil || err.Error() != tt.want {
				t.Fatalf("refresh error = %v, want %q", err, tt.want)
			}
			if !tt.wantFailure {
				if len(d.subscriptions.subs) != 0 || len(d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries) != 0 {
					t.Fatal("admission rejection published feed state or a refresh failure")
				}
				return
			}
			info := d.Status(t.Context()).Subscriptions["feed"]
			st := d.subscriptions.subs["feed"]
			if info.Error != tt.want || info.LastCheck.Before(start) || !info.LastUpdated.IsZero() || info.Pending {
				t.Fatalf("bad URL did not publish only the safe failure: %+v", info)
			}
			if st.failures != 1 || st.nextRetry.Before(info.LastCheck.Add(30*time.Second)) || st.cancelFetch != nil {
				t.Fatal("bad URL must release the fetch slot and back off its next fetch")
			}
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
						t.Error("refresh workers did not finish during cleanup")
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
				t.Fatalf("refresh returned before preparing fetch context: %v", err)
			case <-time.After(wait):
				t.Fatal("refresh did not reach the fetch barrier")
			}
			competingDone = make(chan struct{})
			var competingErr error
			go func() {
				defer close(competingDone)
				competingErr = d.RefreshSubscription(parent, "feed")
			}()
			select {
			case <-competingDone:
				if competingErr == nil || competingErr.Error() != `subscription "feed" is already refreshing` {
					t.Fatalf("concurrent refresh error = %v", competingErr)
				}
			case <-time.After(wait):
				t.Fatal("concurrent refresh blocked while the first refresh was paused")
			}
			if !d.mu.TryLock() {
				t.Fatal("daemon lock is not available after the competing refresh returned")
			}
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
				t.Fatal("refresh did not finish after releasing the fetch barrier")
			}
			if !d.mu.TryLock() {
				t.Fatal("refresh returned without releasing the daemon lock")
			}
			d.mu.Unlock()
			info := d.Status(t.Context()).Subscriptions["feed"]
			switch action {
			case "request canceled":
				const want = "subscription download canceled"
				if err == nil || err.Error() != want || info.Error != want || info.LastCheck.IsZero() {
					t.Fatalf("request cancellation error = %v; status = %+v", err, info)
				}
				if !info.Pending || info.PendingRevision != "operator-token" || info.LastUpdated != lastUpdated || st.cancelFetch != nil {
					t.Fatalf("request cancellation disturbed pending/live status or left a fetch in progress: %+v", info)
				}
				assertRefreshBoundaryAudit(t, d, "Subscription refresh failed", want)
			default:
				if !errors.Is(err, ErrStaleRevision) || !info.LastCheck.IsZero() || info.Error != "" {
					t.Fatalf("stale result displaced current status: err=%v status=%+v", err, info)
				}
				if action == "source replaced" && (!sourceCanceled || info.Pending || !info.LastUpdated.IsZero()) {
					t.Fatalf("replaced source was not canceled and discarded: canceled=%v status=%+v", sourceCanceled, info)
				}
				if len(d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries) != 0 {
					t.Fatal("stale refresh was audited as a download failure")
				}
			}
			if got := d.Config().SubscriptionMembers("feed"); !slices.Equal(got, []string{"feed-m-a", "feed-m-b"}) {
				t.Fatalf("canceled refresh changed the live list: %v", got)
			}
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
	if err != nil || len(servers) != 1 || servers[0].Name != "A" || servers[0].Link != linkA {
		t.Fatalf("mixed feed did not retain only the supported profile: %+v, %v", servers, err)
	}
	next, changed := members.Refresh(d.cfg, "feed", servers)
	if got := next.SubscriptionMembers("feed"); !changed || !slices.Equal(got, []string{"feed-m-a"}) {
		t.Fatalf("partial feed should stage the removal of its unreadable member: changed=%v members=%v", changed, got)
	}
	if got := d.Config().SubscriptionMembers("feed"); !slices.Equal(got, []string{"feed-m-a", "feed-m-b"}) {
		t.Fatalf("staging mutated the last-known-good live list: %v", got)
	}
	if parsed, err := subscription.Parse([]byte("unsupported://synthetic")); err == nil || len(parsed) != 0 || strings.Contains(err.Error(), "synthetic") {
		t.Fatalf("unreadable feed must be rejected without exposing raw input: %v, %v", parsed, err)
	}
}

func TestSubscriptionRefreshCompileRejection(t *testing.T) {
	d := refreshBoundaryDaemon("https://example.invalid/feed")
	// Saved legacy links can pass model validation but fail compilation.
	// Use a synthetic legacy link outside the feed to force that boundary
	// before any engine call, independently of the parser's accepted subset.
	d.cfg.Connections[0].Link = "trojan://placeholder@example.invalid:443?synthetic-marker=%zz"
	if err := d.cfg.Validate(); err != nil {
		t.Fatalf("legacy fixture must reach compilation: %v", err)
	}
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
	if deferred != nil {
		t.Fatalf("automatic activation should honor apply backoff: %v", deferred)
	}
	if err := d.ApplyPendingSubscription(t.Context(), "feed", "config-v1", "stale-token"); !errors.Is(err, ErrStaleRevision) {
		t.Fatalf("old token must not authorize activation: %v", err)
	}
	if current := d.Status(t.Context()).Subscriptions["feed"]; !current.Pending || current.PendingRevision != "operator-token" ||
		current.PendingSince != since || current.LastUpdated != updated || current.Error != before.Error {
		t.Fatalf("automatic backoff or stale authorization lost the current staging: %+v", current)
	}
	err := d.ApplyPendingSubscription(t.Context(), "feed", "config-v1", "operator-token")
	const want = "invalid subscription revision: the refreshed server list does not compile"
	if !errors.Is(err, errInvalidRevision) || err.Error() != want {
		t.Fatalf("compile rejection must return a generic diagnostic: %v", err)
	}
	info := d.Status(t.Context()).Subscriptions["feed"]
	if info.Error != want || info.Pending || info.PendingRevision != "" || info.LastUpdated != updated ||
		!slices.Equal(info.Members, []string{"feed-m-a", "feed-m-b"}) {
		t.Fatalf("compile rejection must preserve live service and publish a safe diagnostic: %+v", info)
	}
	if cfg := d.Config(); cfg.Revision != "config-v1" || !slices.Equal(cfg.SubscriptionMembers("feed"), []string{"feed-m-a", "feed-m-b"}) {
		t.Fatal("compile rejection changed the applied configuration")
	}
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
	if len(entries) != 1 || entries[0].Actor != "subscription" || entries[0].Target != "feed" ||
		entries[0].Action != action || entries[0].Result != "error" || entries[0].Details != details {
		t.Fatalf("expected one safe subscription audit entry, got %+v", entries)
	}
}
