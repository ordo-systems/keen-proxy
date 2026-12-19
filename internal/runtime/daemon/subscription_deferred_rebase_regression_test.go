package daemon

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription/members"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

// TestDeferredRefreshRebasesUnrelatedUserEdit pins a staged update while an
// unrelated user edit is applied: the same pending revision remains staged,
// the old list stays live until the idle retry, and that retry preserves the
// edit while activating the new list and revision.
func TestDeferredRefreshRebasesUnrelatedUserEdit(t *testing.T) {
	holdMemoryLimit(t)
	var fetches atomic.Int32
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetches.Add(1)
		_, _ = w.Write([]byte(linkA))
	}))
	t.Cleanup(feed.Close)

	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)
	cfg := quietConfig(t)
	cfg.Subscriptions = []model.Subscription{{
		ID: "feed", Name: "Feed", URL: feed.URL, Mode: model.SubscriptionAuto, AutoUpdate: true, RefreshInterval: 600,
	}}
	cfg, _ = members.Refresh(cfg, "feed", parseServers(t, linkB))
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}

	client, inbound := net.Pipe()
	defer client.Close()
	defer inbound.Close()
	meta := adapter.InboundContext{Destination: M.SocksaddrFrom(netip.MustParseAddr("198.51.100.7"), 443)}
	flow := d.stats.RoutedConnection(t.Context(), inbound, meta, nil, tagOutbound{tag: model.TargetDirect})
	closeFlow := sync.OnceFunc(func() { flow.Close() })
	defer closeFlow()

	if err := d.RefreshSubscription(t.Context(), "feed"); err != nil {
		t.Fatalf("deferred refresh failed: %v", err)
	}
	if got := fetches.Load(); got != 1 {
		t.Fatalf("provider requests after staging = %d, want 1", got)
	}
	stagedStatus := d.Status(t.Context()).Subscriptions["feed"]
	if !stagedStatus.Pending || stagedStatus.PendingRevision == "" || stagedStatus.Error != "" || !stagedStatus.LastUpdated.IsZero() {
		t.Fatal("deferred staging did not publish a clean pending revision")
	}
	pendingRevision := stagedStatus.PendingRevision
	staged := d.Config()
	if links := membersByLink(t, staged); len(links) != 1 {
		t.Fatal("staging changed the live feed list before activation")
	} else if _, ok := links[linkB]; !ok {
		t.Fatal("staging replaced the old live feed link before activation")
	}

	// Edit unrelated configuration while the staged update waits for idle.
	staged.API.NoTokenFrom = []string{"192.0.2.0/24"}
	if err := d.Apply(t.Context(), staged); err != nil {
		t.Fatalf("unrelated user edit failed: %v", err)
	}
	edited := d.Config()
	editedRevision := edited.Revision
	if !slices.Equal(edited.API.NoTokenFrom, []string{"192.0.2.0/24"}) {
		t.Fatal("unrelated user edit was not applied")
	}
	if links := membersByLink(t, edited); len(links) != 1 {
		t.Fatal("unrelated edit changed the live feed list")
	} else if _, ok := links[linkB]; !ok {
		t.Fatal("unrelated edit dropped the old live feed link")
	}
	editedStatus := d.Status(t.Context()).Subscriptions["feed"]
	if !editedStatus.Pending || editedStatus.PendingRevision != pendingRevision || editedStatus.Error != "" || !editedStatus.LastUpdated.IsZero() {
		t.Fatal("unrelated edit changed pending status or applied the staged list")
	}

	closeFlow()
	d.subscriptionTick(t.Context())
	if got := fetches.Load(); got != 1 {
		t.Fatalf("provider requests after idle retry = %d, want 1", got)
	}
	applied := d.Config()
	if !slices.Equal(applied.API.NoTokenFrom, []string{"192.0.2.0/24"}) {
		t.Fatal("idle retry lost the unrelated user edit")
	}
	if links := membersByLink(t, applied); len(links) != 1 {
		t.Fatal("idle retry did not replace the feed list with one member")
	} else if _, ok := links[linkA]; !ok {
		t.Fatal("idle retry did not apply the staged feed link")
	}
	if applied.Revision == "" || applied.Revision == editedRevision {
		t.Fatal("idle retry did not publish a new revision")
	}
	status := d.Status(t.Context())
	if status.ConfigRevision != applied.Revision {
		t.Fatal("status and config revisions disagree after idle retry")
	}
	feedStatus := status.Subscriptions["feed"]
	if feedStatus.Pending || feedStatus.PendingRevision != "" || feedStatus.Error != "" || feedStatus.LastUpdated.IsZero() {
		t.Fatal("idle retry did not finish the staged update cleanly")
	}
}
