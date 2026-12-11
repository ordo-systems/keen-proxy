package stats

import (
	"context"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

type fakeOut struct {
	adapter.Outbound
	tag string
}

func (f fakeOut) Tag() string { return f.tag }

func TestTrackerCountsAndSamples(t *testing.T) {
	tr := NewTracker()
	client, inbound := net.Pipe()
	defer client.Close()
	meta := adapter.InboundContext{Domain: "YouTube.com", Destination: M.SocksaddrFrom(netip.MustParseAddr("142.250.1.1"), 443)}
	c := tr.RoutedConnection(context.Background(), inbound, meta, nil, fakeOut{tag: "fi"})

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
		tr.open(adapter.InboundContext{Domain: name}, fakeOut{tag: "fi"}).host.down.Store(int64(i))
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
	tr.sample(time.Now())
	if tr.Retire("rotated") {
		t.Error("a tag with live flows must not retire")
	}
	c.Close()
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
			name: "bracketed ipv6 literal in domain",
			meta: adapter.InboundContext{Domain: "[2001:DB8::1]"},
			want: "2001:db8::1",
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
	tr.OnRoute = func(m adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) {
		observed = append(observed, HostOf(m))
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
