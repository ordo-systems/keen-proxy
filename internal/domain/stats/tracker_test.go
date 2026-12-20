package stats

import (
	"context"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeOut struct {
	adapter.Outbound
	tag string
}

func (f fakeOut) Tag() string { return f.tag }

type testProtocolSelector struct {
	adapter.OutboundGroup
	calls []string
}

func (*testProtocolSelector) Tag() string { return "selector" }

func (s *testProtocolSelector) Selected(network string) adapter.Outbound {
	s.calls = append(s.calls, network)
	if network == "udp" {
		return fakeOut{tag: "generated-bound-exit"}
	}
	return fakeOut{tag: "proxy"}
}

type testPacketStream struct{ N.PacketConn }

func (testPacketStream) Close() error { return nil }

type testDetouredExit struct{ fakeOut }

func (testDetouredExit) Dependencies() []string { return []string{"transport-detour"} }

func TestTrackerUsesCapturedRoutingHandoff(t *testing.T) {
	group := &testProtocolSelector{}
	exit := testDetouredExit{fakeOut{tag: "logical-exit"}}
	for _, tc := range []struct {
		name  string
		chain []adapter.Outbound
		want  RouteSelection
	}{
		{"plain with detour", []adapter.Outbound{exit}, RouteSelection{"logical-exit", "logical-exit", "logical-exit"}},
		{"nested", []adapter.Outbound{group, fakeOut{tag: "inner-selector"}, exit}, RouteSelection{"selector", "inner-selector", "logical-exit"}},
		// lx can stop at a URL-test group that will select inside its dial.
		// The tracker runs before dialing, so it must not guess a leaf here.
		{"deferred pick", []adapter.Outbound{group}, RouteSelection{"selector", "selector", "selector"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			group.calls = nil
			tr := NewTracker()
			var got RouteSelection
			tr.OnRoute = func(_ adapter.InboundContext, _ adapter.Rule, selection RouteSelection) string {
				got = selection
				return selection.Leaf
			}
			tr.RoutedPacketConnection(t.Context(), testPacketStream{}, adapter.InboundContext{
				Domain: "udp.example", OutboundChain: tc.chain,
			}, nil, group).Close()
			require.Equal(t, tc.want, got)
			require.Empty(t, group.calls, "live selector should not be called")
			_, total := tr.Hosts(tc.want.Leaf, "", 0)
			require.Equal(t, 1, total, "captured leaf %q", tc.want.Leaf)
		})
	}
}

func TestTrackerAccountsForObservedSelection(t *testing.T) {
	tr := NewTracker()
	group := &testProtocolSelector{}
	var seen []RouteSelection
	tr.OnRoute = func(_ adapter.InboundContext, _ adapter.Rule, selection RouteSelection) string {
		seen = append(seen, selection)
		if selection.Leaf == "generated-bound-exit" {
			return "direct"
		}
		return selection.Leaf
	}
	peer, stream := net.Pipe()
	defer peer.Close()
	tr.RoutedConnection(t.Context(), stream, adapter.InboundContext{Domain: "tcp.example"}, nil, group).Close()
	tr.RoutedPacketConnection(t.Context(), testPacketStream{}, adapter.InboundContext{Domain: "udp.example"}, nil, group).Close()
	require.Equal(t, []string{"tcp", "udp"}, group.calls)
	require.Equal(t, []RouteSelection{
		{Routed: "selector", Member: "proxy", Leaf: "proxy"},
		{Routed: "selector", Member: "generated-bound-exit", Leaf: "generated-bound-exit"},
	}, seen)
	for tag, want := range map[string]string{"proxy": "tcp.example", "direct": "udp.example"} {
		hosts, total := tr.Hosts(tag, "", 0)
		assert.Equal(t, 1, total, "%s hosts total", tag)
		if assert.Len(t, hosts, 1, "%s hosts", tag) {
			assert.Equal(t, want, hosts[0].Host, "%s host", tag)
		}
	}
	_, total := tr.Hosts("generated-bound-exit", "", 0)
	assert.Equal(t, 0, total, "physical leaf retained a separate host bucket")
}

func TestTrackerCountsAndSamples(t *testing.T) {
	tr := NewTracker()
	client, inbound := net.Pipe()
	defer client.Close()
	meta := adapter.InboundContext{Domain: "YouTube.com", Destination: M.SocksaddrFrom(netip.MustParseAddr("142.250.1.1"), 443)}
	c := tr.RoutedConnection(context.Background(), inbound, meta, nil, fakeOut{tag: "fi"})
	require.False(t, tr.Idle(), "restart gate idle while the routed connection is active")

	// The device sends 100 bytes (upload) and receives 300 bytes (download).
	go func() { client.Write(make([]byte, 100)); io.ReadFull(client, make([]byte, 300)) }()
	_, err := io.ReadFull(c, make([]byte, 100))
	require.NoError(t, err)
	_, err = c.Write(make([]byte, 300))
	require.NoError(t, err)

	tr.sample(time.Now())
	snap := tr.Snapshot(true)
	require.Len(t, snap.Outbounds, 1)
	o := snap.Outbounds[0]
	assert.Equal(t, "fi", o.Tag)
	assert.Equal(t, int64(100), o.UpTotal)
	assert.Equal(t, int64(300), o.DownTotal)
	assert.Equal(t, 1, o.Active)
	assert.Equal(t, 1, o.Unique)
	assert.Equal(t, 300*8/SampleInterval.Seconds(), o.Down)
	if assert.Len(t, o.Top, 1) {
		assert.Equal(t, "youtube.com", o.Top[0].Host)
		assert.Equal(t, int64(1), o.Top[0].Requests)
	}

	c.Close()
	require.True(t, tr.Idle(), "restart gate still active after the routed connection closed")
	tr.sample(time.Now())
	o = tr.Snapshot(false).Outbounds[0]
	assert.Equal(t, 0, o.Active)
	assert.Equal(t, 0, o.Unique)
	assert.Equal(t, 1, o.PeakUniq)
	assert.Equal(t, float64(0), o.Down)
	hosts, total := tr.Hosts("fi", "tube", 10)
	assert.Equal(t, 1, total)
	if assert.Len(t, hosts, 1) {
		assert.Equal(t, int64(300), hosts[0].Down)
	}
	h, _ := tr.Hosts("fi", "nomatch", 10)
	assert.Empty(t, h)
}

func TestTrackerRunStopsOnCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := NewTracker()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan struct{})
		go func() {
			defer close(done)
			tr.Run(ctx)
		}()
		synctest.Wait() // Park Run before cancelling; no fake time has elapsed.
		select {
		case <-done:
			require.Fail(t, "Run returned before context cancellation")
		default:
		}
		cancel()
		synctest.Wait()
		// A regression that ignores cancellation leaves Run parked on its
		// ticker; fail immediately instead of blocking the test.
		select {
		case <-done:
		default:
			require.Fail(t, "Run did not return after context cancellation")
		}
	})
}

func TestEvictsOldHosts(t *testing.T) {
	tr := NewTracker()
	for i := 0; i < MaxHosts+10; i++ {
		meta := adapter.InboundContext{Destination: M.SocksaddrFrom(netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}), 80)}
		a, b := net.Pipe()
		tr.RoutedConnection(context.Background(), a, meta, nil, fakeOut{tag: "direct"}).Close()
		b.Close()
	}
	_, total := tr.Hosts("direct", "", 0)
	assert.Equal(t, MaxHosts, total)
}

// The panel previews the ranking and offers the rest only when total says more
// hosts match the current filter.
func TestHostsTotalCountsFilteredMatchesBeforeLimit(t *testing.T) {
	tr := NewTracker()
	for i := 0; i < 15; i++ {
		name := "video" + strconv.Itoa(i) + ".example"
		if i >= 12 {
			name = "mail" + strconv.Itoa(i) + ".example"
		}
		tr.open(adapter.InboundContext{Domain: name}, "fi").host.down.Store(int64(i))
	}
	list, total := tr.Hosts("fi", "VIDEO", 10)
	require.Equal(t, 12, total)
	require.Len(t, list, 10)
	require.Equal(t, "video11.example", list[0].Host)
	require.Equal(t, "video2.example", list[9].Host)
	all, total := tr.Hosts("fi", "", 15)
	require.Equal(t, 15, total)
	require.Len(t, all, 15)
}

func TestRetireDropsIdleHistoryOnly(t *testing.T) {
	tr := NewTracker()
	meta := adapter.InboundContext{Destination: M.SocksaddrFrom(netip.MustParseAddr("198.51.100.9"), 443)}
	a, b := net.Pipe()
	defer b.Close()
	c := tr.RoutedConnection(context.Background(), a, meta, nil, fakeOut{tag: "rotated"})
	p := tr.RoutedPacketConnection(context.Background(), testPacketStream{}, meta, nil, fakeOut{tag: "rotated"})
	tr.sample(time.Now())
	assert.False(t, tr.Retire("rotated"), "a tag with live flows must not retire")
	c.Close()
	assert.False(t, tr.Idle(), "tracker idle while the packet flow is still active")
	assert.False(t, tr.Retire("rotated"), "a tag with a live packet flow must not retire")
	p.Close()
	assert.True(t, tr.Idle(), "tracker still active after the packet flow closed")
	assert.True(t, tr.Retire("rotated"), "idle retired tag must be dropped")
	assert.True(t, tr.Retire("rotated"), "already absent tags must report completed retirement")
	assert.True(t, tr.Retire("never-used"), "already absent tags must report completed retirement")
	for _, o := range tr.Snapshot(false).Outbounds {
		assert.NotEqual(t, "rotated", o.Tag, "retired tag still present in the snapshot")
	}
}

func TestHostOfNormalizesAndBoundsObservedHosts(t *testing.T) {
	maxLabel := strings.Repeat("a", 63)
	maxValidName := maxLabel + "." + maxLabel + "." + maxLabel + "." + strings.Repeat("b", 61)
	require.Len(t, maxValidName, 253, "test setup: maxValidName len")
	longLabelHost := strings.Repeat("a", 16<<10) + ".example"
	longMultiLabelHost := strings.Repeat(strings.Repeat("x", 60)+".", 280) + "example"

	cases := []struct {
		name string
		meta adapter.InboundContext
		want string
	}{
		{
			name: "mixed case domain",
			meta: adapter.InboundContext{Domain: "YouTube.COM"},
			want: "youtube.com",
		},
		{
			name: "trailing dot domain",
			meta: adapter.InboundContext{Domain: "Sub.Example.COM."},
			want: "sub.example.com",
		},
		{
			name: "single label host",
			meta: adapter.InboundContext{Domain: "LocalHost"},
			want: "localhost",
		},
		{
			name: "numeric leading domain",
			meta: adapter.InboundContext{Domain: "123.Example.COM"},
			want: "123.example.com",
		},
		{
			name: "numeric leading single label host",
			meta: adapter.InboundContext{Domain: "3Com"},
			want: "3com",
		},
		{
			name: "max 253 byte domain",
			meta: adapter.InboundContext{Domain: maxValidName},
			want: maxValidName,
		},
		{
			name: "max 253 byte domain with trailing dot",
			meta: adapter.InboundContext{Domain: maxValidName + "."},
			want: maxValidName,
		},
		{
			name: "fqdn fallback",
			meta: adapter.InboundContext{Destination: M.Socksaddr{Fqdn: "API.Example.Net."}},
			want: "api.example.net",
		},
		{
			name: "ipv4 destination fallback",
			meta: adapter.InboundContext{Destination: M.SocksaddrFrom(netip.MustParseAddr("192.0.2.10"), 443)},
			want: "192.0.2.10",
		},
		{
			name: "ipv6 destination fallback",
			meta: adapter.InboundContext{Destination: M.SocksaddrFrom(netip.MustParseAddr("2001:db8::1"), 443)},
			want: "2001:db8::1",
		},
		{
			name: "ipv4 literal in domain",
			meta: adapter.InboundContext{Domain: "198.51.100.7"},
			want: "198.51.100.7",
		},
		{
			name: "mapped ipv4 literal in domain",
			meta: adapter.InboundContext{Domain: "::ffff:198.51.100.7"},
			want: "198.51.100.7",
		},
		{
			name: "ipv6 starting with hex letter",
			meta: adapter.InboundContext{Domain: "FE80::1"},
			want: "fe80::1",
		},
		{
			name: "ipv6 compressed prefix",
			meta: adapter.InboundContext{Domain: "::1"},
			want: "::1",
		},
		{
			name: "bracketed ipv6 literal in domain",
			meta: adapter.InboundContext{Domain: "[2001:DB8::1]"},
			want: "2001:db8::1",
		},
		{
			name: "bracketed ipv4 literal rejected",
			meta: adapter.InboundContext{Domain: "[198.51.100.7]"},
			want: InvalidHost,
		},
		{
			name: "bracketed mapped ipv6 literal in domain",
			meta: adapter.InboundContext{Domain: "[::ffff:198.51.100.7]"},
			want: "198.51.100.7",
		},
		{
			name: "bracketed ipv6 with zone rejected",
			meta: adapter.InboundContext{Domain: "[fe80::1%eth0]"},
			want: InvalidHost,
		},
		{
			name: "bracketed domain rejected",
			meta: adapter.InboundContext{Domain: "[example.com]"},
			want: InvalidHost,
		},
		{
			name: "unclosed bracketed ipv6 rejected",
			meta: adapter.InboundContext{Domain: "[2001:db8::1"},
			want: InvalidHost,
		},
		{
			name: "unopened bracketed ipv6 rejected",
			meta: adapter.InboundContext{Domain: "2001:db8::1]"},
			want: InvalidHost,
		},
		{
			name: "double bracketed ipv6 rejected",
			meta: adapter.InboundContext{Domain: "[[2001:db8::1]]"},
			want: InvalidHost,
		},
		{
			name: "16 KiB single label host",
			meta: adapter.InboundContext{Domain: longLabelHost, Destination: M.SocksaddrFrom(netip.MustParseAddr("192.0.2.1"), 443)},
			want: InvalidHost,
		},
		{
			name: "16 KiB multi label host",
			meta: adapter.InboundContext{Domain: longMultiLabelHost},
			want: InvalidHost,
		},
		{
			name: "254 byte host without trailing dot",
			meta: adapter.InboundContext{Domain: maxValidName + "c"},
			want: InvalidHost,
		},
		{
			name: "64 byte label",
			meta: adapter.InboundContext{Domain: strings.Repeat("a", 64) + ".example"},
			want: InvalidHost,
		},
		{
			name: "double trailing dot",
			meta: adapter.InboundContext{Domain: "example.com.."},
			want: InvalidHost,
		},
		{
			name: "leading hyphen",
			meta: adapter.InboundContext{Domain: "-bad.example.com"},
			want: InvalidHost,
		},
		{
			name: "trailing hyphen",
			meta: adapter.InboundContext{Domain: "bad-.example.com"},
			want: InvalidHost,
		},
		{
			name: "whitespace and control chars",
			meta: adapter.InboundContext{Domain: "bad\nhost.example"},
			want: InvalidHost,
		},
		{
			name: "all numeric non-ip",
			meta: adapter.InboundContext{Domain: "999.999.999.999"},
			want: InvalidHost,
		},
		{
			name: "trailing dot numeric host rejected",
			meta: adapter.InboundContext{Domain: "198.51.100.7."},
			want: InvalidHost,
		},
		{
			name: "trailing dot ipv6 host rejected",
			meta: adapter.InboundContext{Domain: "2001:db8::1."},
			want: InvalidHost,
		},
		{
			name: "ipv6 with zone rejected",
			meta: adapter.InboundContext{Domain: "fe80::1%eth0"},
			want: InvalidHost,
		},
		{
			name: "empty context",
			meta: adapter.InboundContext{},
			want: InvalidHost,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, HostOf(tc.meta))
		})
	}
}

func TestTrackerCollapsesOversizedAndInvalidHosts(t *testing.T) {
	tr := NewTracker()
	var observed []string
	tr.OnRoute = func(m adapter.InboundContext, _ adapter.Rule, selection RouteSelection) string {
		observed = append(observed, HostOf(m))
		return selection.Leaf
	}

	inputs := []string{
		"a" + strings.Repeat("0", 16<<10) + ".example",
		"b" + strings.Repeat("1", 16<<10) + ".example",
		"bad host\x00.example",
		"-invalid-.example",
	}
	for _, host := range inputs {
		a, b := net.Pipe()
		meta := adapter.InboundContext{
			Domain:      host,
			Destination: M.SocksaddrFrom(netip.MustParseAddr("198.51.100.1"), 443),
		}
		tr.RoutedConnection(context.Background(), a, meta, nil, fakeOut{tag: "direct"}).Close()
		b.Close()
	}

	require.Len(t, observed, len(inputs))
	for i, h := range observed {
		assert.Equal(t, InvalidHost, h, "OnRoute[%d]", i)
	}

	hosts, total := tr.Hosts("direct", "", 0)
	require.Equal(t, 1, total)
	require.Len(t, hosts, 1)
	assert.Equal(t, InvalidHost, hosts[0].Host)
	assert.Equal(t, int64(len(inputs)), hosts[0].Requests)
}

func TestTopHostsRankingLimitsBoundariesAndEmpty(t *testing.T) {
	tr := NewTracker()
	fixtures := make([]Host, 13)
	for i := range fixtures {
		fixtures[i] = Host{
			Host:     "host-" + strconv.Itoa(i) + ".example",
			Requests: int64(i + 1),
			Down:     int64(13 - i),
			Up:       int64((i*5+3)%13 + 1),
			LastSeen: int64(1_700_000_000_000) + int64((i*7+5)%13+1),
		}
		c := tr.open(adapter.InboundContext{Domain: fixtures[i].Host}, "direct")
		c.host.requests.Store(fixtures[i].Requests)
		c.host.down.Store(fixtures[i].Down)
		c.host.up.Store(fixtures[i].Up)
		c.host.lastSeen.Store(fixtures[i].LastSeen)
		tr.close(c)
	}
	snap := tr.Snapshot(false)
	wantTop := []Host{fixtures[12], fixtures[11], fixtures[10], fixtures[9], fixtures[8]}
	require.Len(t, snap.Outbounds, 1)
	require.Equal(t, wantTop, snap.Outbounds[0].Top)
	for _, tc := range []struct{ limit, rows int }{{-1, 13}, {0, 13}, {1, 1}, {5, 5}, {10, 10}, {11, 11}, {20, 13}} {
		got, total := tr.Hosts("direct", "", tc.limit)
		require.Equal(t, len(fixtures), total, "Hosts(limit=%d)", tc.limit)
		require.Equal(t, fixtures[:tc.rows], got, "Hosts(limit=%d)", tc.limit)
	}
	empty := NewTracker()
	empty.mu.Lock()
	empty.outboundLocked("empty")
	empty.mu.Unlock()
	top := empty.Snapshot(false).Outbounds[0].Top
	require.NotNil(t, top, "empty Snapshot Top must be non-nil")
	require.Empty(t, top)
	for _, tc := range []struct {
		tr    *Tracker
		tag   string
		query string
	}{{empty, "empty", ""}, {empty, "empty", "x"}, {tr, "missing", ""}, {tr, "direct", "nomatch"}} {
		got, total := tc.tr.Hosts(tc.tag, tc.query, 5)
		require.NotNil(t, got, "Hosts(%q, %q) must be non-nil", tc.tag, tc.query)
		require.Empty(t, got, "Hosts(%q, %q)", tc.tag, tc.query)
		require.Equal(t, 0, total, "Hosts(%q, %q)", tc.tag, tc.query)
	}
}

func TestTopHostsTiesAtCutoff(t *testing.T) {
	tr := NewTracker()
	scores := []int64{90, 60, 60, 50}
	for i, score := range scores {
		c := tr.open(adapter.InboundContext{Domain: "tie-" + strconv.Itoa(i) + ".example"}, "direct")
		c.host.down.Store(score)
		tr.close(c)
	}
	got, total := tr.Hosts("direct", "", 2)
	require.Equal(t, 4, total)
	require.Len(t, got, 2)
	require.Equal(t, "tie-0.example", got[0].Host)
	require.Equal(t, int64(90), got[0].Down)
	require.Contains(t, []string{"tie-1.example", "tie-2.example"}, got[1].Host, "runner-up should be one of the tied Down 60 hosts")
	require.Equal(t, int64(60), got[1].Down)
}
