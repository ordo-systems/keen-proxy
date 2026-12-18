package stats

import (
	"context"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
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
			if got != tc.want || len(group.calls) != 0 {
				t.Fatalf("observed %+v, want %+v; live selector calls=%v", got, tc.want, group.calls)
			}
			if _, total := tr.Hosts(tc.want.Leaf, "", 0); total != 1 {
				t.Fatalf("captured leaf %q has %d hosts, want 1", tc.want.Leaf, total)
			}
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
	if !slices.Equal(group.calls, []string{"tcp", "udp"}) ||
		!slices.Equal(seen, []RouteSelection{
			{Routed: "selector", Member: "proxy", Leaf: "proxy"},
			{Routed: "selector", Member: "generated-bound-exit", Leaf: "generated-bound-exit"},
		}) {
		t.Fatalf("selection called for %v and recorded %v", group.calls, seen)
	}
	for tag, want := range map[string]string{"proxy": "tcp.example", "direct": "udp.example"} {
		hosts, total := tr.Hosts(tag, "", 0)
		if total != 1 || len(hosts) != 1 || hosts[0].Host != want {
			t.Errorf("%s hosts = %+v (%d), want %s", tag, hosts, total, want)
		}
	}
	if _, total := tr.Hosts("generated-bound-exit", "", 0); total != 0 {
		t.Errorf("physical leaf retained a separate host bucket")
	}
}

func TestTrackerCountsAndSamples(t *testing.T) {
	tr := NewTracker()
	client, inbound := net.Pipe()
	defer client.Close()
	meta := adapter.InboundContext{Domain: "YouTube.com", Destination: M.SocksaddrFrom(netip.MustParseAddr("142.250.1.1"), 443)}
	c := tr.RoutedConnection(context.Background(), inbound, meta, nil, fakeOut{tag: "fi"})
	if tr.Idle() {
		t.Fatal("restart gate idle while the routed connection is active")
	}

	// The device sends 100 bytes (upload) and receives 300 bytes (download).
	go func() { client.Write(make([]byte, 100)); io.ReadFull(client, make([]byte, 300)) }()
	if _, err := io.ReadFull(c, make([]byte, 100)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(make([]byte, 300)); err != nil {
		t.Fatal(err)
	}

	tr.sample(time.Now())
	snap := tr.Snapshot(true)
	if len(snap.Outbounds) != 1 {
		t.Fatalf("outbounds: %+v", snap.Outbounds)
	}
	o := snap.Outbounds[0]
	if o.Tag != "fi" || o.UpTotal != 100 || o.DownTotal != 300 || o.Active != 1 || o.Unique != 1 {
		t.Errorf("summary: %+v", o)
	}
	if o.Down != 300*8/SampleInterval.Seconds() {
		t.Errorf("speed: %v", o.Down)
	}
	if len(o.Top) != 1 || o.Top[0].Host != "youtube.com" || o.Top[0].Requests != 1 {
		t.Errorf("top: %+v", o.Top)
	}

	c.Close()
	if !tr.Idle() {
		t.Fatal("restart gate still active after the routed connection closed")
	}
	tr.sample(time.Now())
	o = tr.Snapshot(false).Outbounds[0]
	if o.Active != 0 || o.Unique != 0 || o.PeakUniq != 1 || o.Down != 0 {
		t.Errorf("after close: %+v", o)
	}
	hosts, total := tr.Hosts("fi", "tube", 10)
	if total != 1 || len(hosts) != 1 || hosts[0].Down != 300 {
		t.Errorf("hosts: %+v %d", hosts, total)
	}
	if h, _ := tr.Hosts("fi", "nomatch", 10); len(h) != 0 {
		t.Errorf("filter: %+v", h)
	}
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
			t.Fatal("Run returned before context cancellation")
		default:
		}
		cancel()
		synctest.Wait()
		// A regression that ignores cancellation leaves Run parked on its
		// ticker; fail immediately instead of blocking the test.
		select {
		case <-done:
		default:
			t.Fatal("Run did not return after context cancellation")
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
	if _, total := tr.Hosts("direct", "", 0); total != MaxHosts {
		t.Errorf("hosts %d, want limit %d", total, MaxHosts)
	}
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
	if total != 12 || len(list) != 10 || list[0].Host != "video11.example" || list[9].Host != "video2.example" {
		t.Fatalf("preview: total %d, %+v", total, list)
	}
	if all, total := tr.Hosts("fi", "", 15); total != 15 || len(all) != 15 {
		t.Fatalf("all: total %d, %d rows", total, len(all))
	}
}

func TestRetireDropsIdleHistoryOnly(t *testing.T) {
	tr := NewTracker()
	meta := adapter.InboundContext{Destination: M.SocksaddrFrom(netip.MustParseAddr("198.51.100.9"), 443)}
	a, b := net.Pipe()
	defer b.Close()
	c := tr.RoutedConnection(context.Background(), a, meta, nil, fakeOut{tag: "rotated"})
	p := tr.RoutedPacketConnection(context.Background(), testPacketStream{}, meta, nil, fakeOut{tag: "rotated"})
	tr.sample(time.Now())
	if tr.Retire("rotated") {
		t.Error("a tag with live flows must not retire")
	}
	c.Close()
	if tr.Idle() {
		t.Error("tracker idle while the packet flow is still active")
	}
	if tr.Retire("rotated") {
		t.Error("a tag with a live packet flow must not retire")
	}
	p.Close()
	if !tr.Idle() {
		t.Error("tracker still active after the packet flow closed")
	}
	if !tr.Retire("rotated") {
		t.Error("idle retired tag must be dropped")
	}
	if !tr.Retire("rotated") || !tr.Retire("never-used") {
		t.Error("already absent tags must report completed retirement")
	}
	for _, o := range tr.Snapshot(false).Outbounds {
		if o.Tag == "rotated" {
			t.Error("retired tag still present in the snapshot")
		}
	}
}

func TestHostOfNormalizesAndBoundsObservedHosts(t *testing.T) {
	maxLabel := strings.Repeat("a", 63)
	maxValidName := maxLabel + "." + maxLabel + "." + maxLabel + "." + strings.Repeat("b", 61)
	if len(maxValidName) != 253 {
		t.Fatalf("test setup: maxValidName len = %d, want 253", len(maxValidName))
	}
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
			if got := HostOf(tc.meta); got != tc.want {
				t.Errorf("HostOf() = %q, want %q", got, tc.want)
			}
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

	if len(observed) != len(inputs) {
		t.Fatalf("OnRoute observed %d entries, want %d", len(observed), len(inputs))
	}
	for i, h := range observed {
		if h != InvalidHost {
			t.Errorf("OnRoute[%d] = %q, want %q", i, h, InvalidHost)
		}
	}

	hosts, total := tr.Hosts("direct", "", 0)
	if total != 1 || len(hosts) != 1 {
		t.Fatalf("hosts = %+v (total=%d), want single collapsed entry", hosts, total)
	}
	if hosts[0].Host != InvalidHost || hosts[0].Requests != int64(len(inputs)) {
		t.Errorf("collapsed host = %+v, want Host=%q Requests=%d", hosts[0], InvalidHost, len(inputs))
	}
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
	if len(snap.Outbounds) != 1 || !slices.Equal(snap.Outbounds[0].Top, wantTop) {
		t.Fatalf("Snapshot Top = %+v, want %+v", snap.Outbounds, wantTop)
	}
	for _, tc := range []struct{ limit, rows int }{{-1, 13}, {0, 13}, {1, 1}, {5, 5}, {10, 10}, {11, 11}, {20, 13}} {
		got, total := tr.Hosts("direct", "", tc.limit)
		if total != len(fixtures) || !slices.Equal(got, fixtures[:tc.rows]) {
			t.Fatalf("Hosts(limit=%d) = %+v total %d, want %d rows total %d", tc.limit, got, total, tc.rows, len(fixtures))
		}
	}
	empty := NewTracker()
	empty.mu.Lock()
	empty.outboundLocked("empty")
	empty.mu.Unlock()
	if top := empty.Snapshot(false).Outbounds[0].Top; top == nil || len(top) != 0 {
		t.Fatalf("empty Snapshot Top = %#v, want non-nil empty", top)
	}
	for _, tc := range []struct {
		tr    *Tracker
		tag   string
		query string
	}{{empty, "empty", ""}, {empty, "empty", "x"}, {tr, "missing", ""}, {tr, "direct", "nomatch"}} {
		if got, total := tc.tr.Hosts(tc.tag, tc.query, 5); got == nil || len(got) != 0 || total != 0 {
			t.Fatalf("Hosts(%q, %q) = %#v total %d, want non-nil empty and total 0", tc.tag, tc.query, got, total)
		}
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
	if total != 4 || len(got) != 2 {
		t.Fatalf("Hosts = %+v total %d, want 2 rows total 4", got, total)
	}
	if got[0].Host != "tie-0.example" || got[0].Down != 90 {
		t.Fatalf("leader = %+v, want tie-0.example with Down 90", got[0])
	}
	if got[1].Host != "tie-1.example" && got[1].Host != "tie-2.example" {
		t.Fatalf("runner-up = %+v, want one of the tied Down 60 hosts", got[1])
	}
	if got[1].Down != 60 {
		t.Fatalf("runner-up = %+v, want Down 60", got[1])
	}
}
