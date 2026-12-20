package daemon

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription"
	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription/members"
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
			if _, _, err := d.FetchSubscription(t.Context(), feed.URL, false, tc.input, subscription.AllowLocalLiteral); err != nil {
				t.Fatal(err)
			}
			select {
			case got := <-headers:
				if got != tc.want {
					t.Fatalf("User-Agent = %q, want %q", got, tc.want)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("feed received no request")
			}
		})
	}

	before := calls.Load()
	if _, _, err := d.FetchSubscription(t.Context(), feed.URL, false, "Provider\r\nX-Injected: yes", subscription.AllowLocalLiteral); err == nil ||
		!strings.Contains(err.Error(), "control characters") || !strings.Contains(err.Error(), "user_agent") {
		t.Fatalf("invalid User-Agent preview error = %v", err)
	}
	if calls.Load() != before {
		t.Fatal("invalid User-Agent contacted the feed")
	}
}

func expectFeedHeader(t *testing.T, headers <-chan string, want string) {
	t.Helper()
	select {
	case got := <-headers:
		if got != want {
			t.Fatalf("User-Agent = %q, want %q", got, want)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("feed received no request; want User-Agent %q", want)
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
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	if got := d.Config().Subscriptions[0].UserAgent; got != "ProviderA/1.0" {
		t.Fatalf("Apply did not trim User-Agent: %q", got)
	}
	saved, err := configstore.Load(path)
	if err != nil || saved.Subscriptions[0].UserAgent != "ProviderA/1.0" {
		t.Fatalf("saved subscription User-Agent lost: %+v, %v", saved, err)
	}

	// The scheduled first download uses each feed's own header.
	d.subscriptionTick(t.Context())
	expectFeedHeader(t, headersA, "ProviderA/1.0")
	expectFeedHeader(t, headersB, "KeenProxy")
	subA := d.Config().SubscriptionByID("feed-a")
	if subA.Mode != model.SubscriptionManual || subA.Selected == "" {
		t.Fatalf("first manual download did not select a member: %+v", subA)
	}
	selected := subA.Selected
	memberIDs := d.Config().SubscriptionMembers("feed-a")
	if len(memberIDs) != 1 {
		t.Fatalf("first download members = %v", memberIDs)
	}

	// A periodic update also uses the configured header.
	d.mu.Lock()
	st := d.subscriptions.subs["feed-a"]
	if st != nil {
		st.lastCheck = time.Now().Add(-time.Hour)
	}
	d.mu.Unlock()
	if st == nil {
		t.Fatal("first download left no subscription state")
	}
	d.subscriptionTick(t.Context())
	expectFeedHeader(t, headersA, "ProviderA/1.0")
	select {
	case got := <-headersB:
		t.Fatalf("feed-b fetched when auto-update was due only for feed-a: %s", got)
	default:
	}

	// A User-Agent-only Apply keeps the manual selection and member IDs, while
	// invalidating the old fetch generation.
	next := d.Config()
	next.Subscriptions[0].UserAgent = "ProviderA/2.0"
	if err := d.Apply(t.Context(), next); err != nil {
		t.Fatal(err)
	}
	applied := d.Config()
	if got := applied.SubscriptionByID("feed-a"); got.UserAgent != "ProviderA/2.0" ||
		got.Selected != selected || !slices.Equal(applied.SubscriptionMembers("feed-a"), memberIDs) {
		t.Fatalf("User-Agent-only Apply changed selection or members: %+v, members=%v", got, applied.SubscriptionMembers("feed-a"))
	}
	d.mu.Lock()
	_, retained := d.subscriptions.subs["feed-a"]
	d.mu.Unlock()
	if retained {
		t.Fatal("User-Agent-only Apply retained old subscription generation state")
	}
	if err := d.RefreshSubscription(t.Context(), "feed-a"); err != nil {
		t.Fatal(err)
	}
	expectFeedHeader(t, headersA, "ProviderA/2.0")

	// Clearing the override restores the default header and keeps the feed.
	reset := d.Config()
	reset.Subscriptions[0].UserAgent = ""
	if err := d.Apply(t.Context(), reset); err != nil {
		t.Fatal(err)
	}
	if got := d.Config().Subscriptions[0].UserAgent; got != "" {
		t.Fatalf("reset retained User-Agent %q", got)
	}
	if err := d.RefreshSubscription(t.Context(), "feed-a"); err != nil {
		t.Fatal(err)
	}
	expectFeedHeader(t, headersA, "KeenProxy")
	after := d.Config()
	if after.Subscriptions[0].UserAgent != "" || after.SubscriptionByID("feed-a").Selected != selected ||
		!slices.Equal(after.SubscriptionMembers("feed-a"), memberIDs) {
		t.Fatalf("reset changed subscription settings, selection, or members: %+v", after.Subscriptions[0])
	}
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
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	originalMember := cfg.ActiveSubscriptionMembers("feed")[0]

	// Stage a list so the User-Agent-only Apply must discard it with the old
	// fetch generation.
	d.mu.Lock()
	st := d.subStateLocked("feed")
	st.pending = &pendingSubscriptionUpdate{servers: parseServers(t, linkB), since: time.Now(), reason: "manual", revision: "staged"}
	d.mu.Unlock()
	if !d.Status(t.Context()).Subscriptions["feed"].Pending {
		t.Fatal("fixture did not stage an update")
	}

	result := make(chan error, 1)
	go func() { result <- d.RefreshSubscription(t.Context(), "feed") }()
	select {
	case got := <-requests:
		if got != "OldClient/1.0" {
			t.Fatalf("in-flight refresh User-Agent = %q", got)
		}
	case err := <-result:
		t.Fatalf("refresh ended before contacting the provider: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("refresh did not contact the provider")
	}

	next := d.Config()
	next.Subscriptions[0].UserAgent = "NewClient/2.0"
	if err := d.Apply(t.Context(), next); err != nil {
		t.Fatal(err)
	}
	select {
	case <-canceled:
	case <-time.After(2 * time.Second):
		t.Fatal("provider did not observe cancellation after User-Agent change")
	}
	select {
	case err := <-result:
		if !errors.Is(err, ErrStaleRevision) {
			t.Fatalf("old User-Agent refresh error = %v, want stale revision", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("canceled refresh did not return")
	}
	info := d.Status(t.Context()).Subscriptions["feed"]
	if info.Pending || info.PendingRevision != "" || info.Error != "" {
		t.Fatalf("User-Agent change retained stale staged update or error: %+v", info)
	}
	if got := d.Config().ActiveSubscriptionMembers("feed"); len(got) != 1 || got[0] != originalMember {
		t.Fatalf("User-Agent change replaced the active member: %v", got)
	}

	if err := d.RefreshSubscription(t.Context(), "feed"); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-requests:
		if got != "NewClient/2.0" {
			t.Fatalf("post-change refresh User-Agent = %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("post-change refresh did not contact the provider")
	}
	if got := d.Config().ActiveSubscriptionMembers("feed"); len(got) != 1 || got[0] != originalMember {
		t.Fatalf("refresh after User-Agent change replaced the active member: %v", got)
	}
}
