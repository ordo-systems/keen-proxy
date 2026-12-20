package daemon

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription/members"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/stretchr/testify/require"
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
	require.NoError(t, d.Apply(t.Context(), cfg))

	client, inbound := net.Pipe()
	defer client.Close()
	defer inbound.Close()
	meta := adapter.InboundContext{Destination: M.SocksaddrFrom(netip.MustParseAddr("198.51.100.7"), 443)}
	flow := d.stats.RoutedConnection(t.Context(), inbound, meta, nil, tagOutbound{tag: model.TargetDirect})
	closeFlow := sync.OnceFunc(func() { flow.Close() })
	defer closeFlow()

	require.NoError(t, d.RefreshSubscription(t.Context(), "feed"), "deferred refresh failed")
	require.Equal(t, int32(1), fetches.Load(), "provider requests after staging")
	stagedStatus := d.Status(t.Context()).Subscriptions["feed"]
	require.True(t, stagedStatus.Pending, "deferred staging did not publish a clean pending revision")
	require.NotEmpty(t, stagedStatus.PendingRevision)
	require.Empty(t, stagedStatus.Error)
	require.True(t, stagedStatus.LastUpdated.IsZero())
	pendingRevision := stagedStatus.PendingRevision
	staged := d.Config()
	links := membersByLink(t, staged)
	require.Len(t, links, 1, "staging changed the live feed list before activation")
	require.Contains(t, links, linkB, "staging replaced the old live feed link before activation")

	// Edit unrelated configuration while the staged update waits for idle.
	staged.API.NoTokenFrom = []string{"192.0.2.0/24"}
	require.NoError(t, d.Apply(t.Context(), staged), "unrelated user edit failed")
	edited := d.Config()
	editedRevision := edited.Revision
	require.Equal(t, []string{"192.0.2.0/24"}, edited.API.NoTokenFrom, "unrelated user edit was not applied")
	links = membersByLink(t, edited)
	require.Len(t, links, 1, "unrelated edit changed the live feed list")
	require.Contains(t, links, linkB, "unrelated edit dropped the old live feed link")
	editedStatus := d.Status(t.Context()).Subscriptions["feed"]
	require.True(t, editedStatus.Pending, "unrelated edit changed pending status or applied the staged list")
	require.Equal(t, pendingRevision, editedStatus.PendingRevision)
	require.Empty(t, editedStatus.Error)
	require.True(t, editedStatus.LastUpdated.IsZero())

	closeFlow()
	d.subscriptionTick(t.Context())
	require.Equal(t, int32(1), fetches.Load(), "provider requests after idle retry")
	applied := d.Config()
	require.Equal(t, []string{"192.0.2.0/24"}, applied.API.NoTokenFrom, "idle retry lost the unrelated user edit")
	links = membersByLink(t, applied)
	require.Len(t, links, 1, "idle retry did not replace the feed list with one member")
	require.Contains(t, links, linkA, "idle retry did not apply the staged feed link")
	require.NotEmpty(t, applied.Revision, "idle retry did not publish a new revision")
	require.NotEqual(t, editedRevision, applied.Revision, "idle retry did not publish a new revision")
	status := d.Status(t.Context())
	require.Equal(t, applied.Revision, status.ConfigRevision, "status and config revisions disagree after idle retry")
	feedStatus := status.Subscriptions["feed"]
	require.False(t, feedStatus.Pending, "idle retry did not finish the staged update cleanly")
	require.Empty(t, feedStatus.PendingRevision)
	require.Empty(t, feedStatus.Error)
	require.False(t, feedStatus.LastUpdated.IsZero())
}
