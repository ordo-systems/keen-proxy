package daemon

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription"
	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription/members"
	"github.com/stretchr/testify/require"
)

func TestDaemonFetchSubscriptionUserAgent(t *testing.T) {
	headers := make(chan string, 4)
	var calls atomic.Int32
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		headers <- r.Header.Get("User-Agent")
		_, _ = w.Write([]byte(linkA))
	}))
	defer feed.Close()
	d := New(Options{})

	for _, tc := range []struct{ name, input, want string }{
		{"custom", "  ProviderClient/1.2  ", "ProviderClient/1.2"},
		{"default", "", "KeenProxy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := d.FetchSubscription(t.Context(), feed.URL, false, tc.input, subscription.AllowLocalLiteral)
			require.NoError(t, err)
			select {
			case got := <-headers:
				require.Equal(t, tc.want, got, "User-Agent")
			case <-time.After(2 * time.Second):
				require.FailNow(t, "feed received no request")
			}
		})
	}

	before := calls.Load()
	_, _, err := d.FetchSubscription(t.Context(), feed.URL, false, "Provider\r\nX-Injected: yes", subscription.AllowLocalLiteral)
	require.Error(t, err)
	require.Contains(t, err.Error(), "control characters")
	require.Contains(t, err.Error(), "user_agent")
	require.Equal(t, before, calls.Load(), "invalid User-Agent contacted the feed")
}

func expectFeedHeader(t *testing.T, headers <-chan string, want string) {
	t.Helper()
	select {
	case got := <-headers:
		require.Equal(t, want, got, "User-Agent")
	case <-time.After(2 * time.Second):
		require.FailNowf(t, "feed received no request", "want User-Agent %q", want)
	}
}

func TestSubscriptionUserAgentLifecycle(t *testing.T) {
	holdMemoryLimit(t)
	headersA, headersB := make(chan string, 8), make(chan string, 8)
	feedA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headersA <- r.Header.Get("User-Agent")
		_, _ = w.Write([]byte(linkA))
	}))
	defer feedA.Close()
	feedB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headersB <- r.Header.Get("User-Agent")
		_, _ = w.Write([]byte(linkB))
	}))
	defer feedB.Close()

	path := filepath.Join(savedConfigDir(t), "config.yaml")
	d := newMemoryDaemon(t, path, &gateRunner{})
	t.Cleanup(d.shutdown)
	cfg := quietConfig(t)
	cfg.Subscriptions = []model.Subscription{
		{ID: "feed-a", URL: feedA.URL, Mode: model.SubscriptionManual, AutoUpdate: true, RefreshInterval: 600, UserAgent: "  ProviderA/1.0  "},
		{ID: "feed-b", URL: feedB.URL, Mode: model.SubscriptionAuto},
	}
	require.NoError(t, d.Apply(t.Context(), cfg))
	require.Equal(t, "ProviderA/1.0", d.Config().Subscriptions[0].UserAgent, "Apply did not trim User-Agent")
	saved, err := configstore.Load(path)
	require.NoError(t, err, "saved subscription User-Agent lost")
	require.Equal(t, "ProviderA/1.0", saved.Subscriptions[0].UserAgent, "saved subscription User-Agent lost")

	// The scheduled first download uses each feed's own header.
	d.subscriptionTick(t.Context())
	expectFeedHeader(t, headersA, "ProviderA/1.0")
	expectFeedHeader(t, headersB, "KeenProxy")
	subA := d.Config().SubscriptionByID("feed-a")
	require.Equal(t, model.SubscriptionManual, subA.Mode, "first manual download did not select a member: %+v", subA)
	require.NotEmpty(t, subA.Selected, "first manual download did not select a member: %+v", subA)
	selected := subA.Selected
	memberIDs := d.Config().SubscriptionMembers("feed-a")
	require.Len(t, memberIDs, 1, "first download members = %v", memberIDs)

	// A periodic update also uses the configured header.
	d.mu.Lock()
	st := d.subscriptions.subs["feed-a"]
	if st != nil {
		st.lastCheck = time.Now().Add(-time.Hour)
	}
	d.mu.Unlock()
	require.NotNil(t, st, "first download left no subscription state")
	d.subscriptionTick(t.Context())
	expectFeedHeader(t, headersA, "ProviderA/1.0")
	select {
	case got := <-headersB:
		require.FailNowf(t, "feed-b fetched when auto-update was due only for feed-a", "%s", got)
	default:
	}

	// A User-Agent-only Apply keeps the manual selection and member IDs, while
	// invalidating the old fetch generation.
	next := d.Config()
	next.Subscriptions[0].UserAgent = "ProviderA/2.0"
	require.NoError(t, d.Apply(t.Context(), next))
	applied := d.Config()
	gotSub := applied.SubscriptionByID("feed-a")
	require.Equal(t, "ProviderA/2.0", gotSub.UserAgent, "User-Agent-only Apply changed selection or members: %+v", gotSub)
	require.Equal(t, selected, gotSub.Selected, "User-Agent-only Apply changed selection or members: %+v", gotSub)
	require.Equal(t, memberIDs, applied.SubscriptionMembers("feed-a"), "User-Agent-only Apply changed selection or members")
	d.mu.Lock()
	_, retained := d.subscriptions.subs["feed-a"]
	d.mu.Unlock()
	require.False(t, retained, "User-Agent-only Apply retained old subscription generation state")
	require.NoError(t, d.RefreshSubscription(t.Context(), "feed-a"))
	expectFeedHeader(t, headersA, "ProviderA/2.0")

	// Clearing the override restores the default header and keeps the feed.
	reset := d.Config()
	reset.Subscriptions[0].UserAgent = ""
	require.NoError(t, d.Apply(t.Context(), reset))
	require.Empty(t, d.Config().Subscriptions[0].UserAgent, "reset retained User-Agent")
	require.NoError(t, d.RefreshSubscription(t.Context(), "feed-a"))
	expectFeedHeader(t, headersA, "KeenProxy")
	after := d.Config()
	require.Empty(t, after.Subscriptions[0].UserAgent, "reset changed subscription settings, selection, or members: %+v", after.Subscriptions[0])
	require.Equal(t, selected, after.SubscriptionByID("feed-a").Selected, "reset changed subscription settings, selection, or members: %+v", after.Subscriptions[0])
	require.Equal(t, memberIDs, after.SubscriptionMembers("feed-a"), "reset changed subscription settings, selection, or members: %+v", after.Subscriptions[0])
}

func TestSubscriptionUserAgentChangeCancelsRefreshAndStagedUpdate(t *testing.T) {
	holdMemoryLimit(t)
	requests := make(chan string, 4)
	canceled, release := make(chan struct{}), make(chan struct{})
	var served atomic.Bool
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r.Header.Get("User-Agent")
		if served.Swap(true) {
			_, _ = w.Write([]byte(linkA))
			return
		}
		select {
		case <-r.Context().Done():
			close(canceled)
		case <-release:
		}
	}))
	defer feed.Close()
	defer close(release)

	d := newMemoryDaemon(t, filepath.Join(savedConfigDir(t), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)
	cfg := quietConfig(t)
	cfg.Subscriptions = []model.Subscription{{ID: "feed", URL: feed.URL, Mode: model.SubscriptionAuto, UserAgent: "OldClient/1.0"}}
	cfg, _ = members.Refresh(cfg, "feed", parseServers(t, linkA))
	require.NoError(t, d.Apply(t.Context(), cfg))
	originalMember := cfg.ActiveSubscriptionMembers("feed")[0]

	// Stage a list so the User-Agent-only Apply must discard it with the old
	// fetch generation.
	d.mu.Lock()
	st := d.subStateLocked("feed")
	st.pending = &pendingSubscriptionUpdate{servers: parseServers(t, linkB), since: time.Now(), reason: "manual", revision: "staged"}
	d.mu.Unlock()
	require.True(t, d.Status(t.Context()).Subscriptions["feed"].Pending, "fixture did not stage an update")

	result := make(chan error, 1)
	go func() { result <- d.RefreshSubscription(t.Context(), "feed") }()
	select {
	case got := <-requests:
		require.Equal(t, "OldClient/1.0", got, "in-flight refresh User-Agent")
	case err := <-result:
		require.FailNowf(t, "refresh ended before contacting the provider", "%v", err)
	case <-time.After(2 * time.Second):
		require.FailNow(t, "refresh did not contact the provider")
	}

	next := d.Config()
	next.Subscriptions[0].UserAgent = "NewClient/2.0"
	require.NoError(t, d.Apply(t.Context(), next))
	select {
	case <-canceled:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "provider did not observe cancellation after User-Agent change")
	}
	select {
	case err := <-result:
		require.ErrorIs(t, err, ErrStaleRevision, "old User-Agent refresh error want stale revision")
	case <-time.After(2 * time.Second):
		require.FailNow(t, "canceled refresh did not return")
	}
	info := d.Status(t.Context()).Subscriptions["feed"]
	require.False(t, info.Pending, "User-Agent change retained stale staged update or error: %+v", info)
	require.Empty(t, info.PendingRevision, "User-Agent change retained stale staged update or error: %+v", info)
	require.Empty(t, info.Error, "User-Agent change retained stale staged update or error: %+v", info)
	activeMembers := d.Config().ActiveSubscriptionMembers("feed")
	require.Len(t, activeMembers, 1, "User-Agent change replaced the active member: %v", activeMembers)
	require.Equal(t, originalMember, activeMembers[0], "User-Agent change replaced the active member: %v", activeMembers)

	require.NoError(t, d.RefreshSubscription(t.Context(), "feed"))
	select {
	case got := <-requests:
		require.Equal(t, "NewClient/2.0", got, "post-change refresh User-Agent")
	case <-time.After(2 * time.Second):
		require.FailNow(t, "post-change refresh did not contact the provider")
	}
	activeMembers = d.Config().ActiveSubscriptionMembers("feed")
	require.Len(t, activeMembers, 1, "refresh after User-Agent change replaced the active member: %v", activeMembers)
	require.Equal(t, originalMember, activeMembers[0], "refresh after User-Agent change replaced the active member: %v", activeMembers)
}
