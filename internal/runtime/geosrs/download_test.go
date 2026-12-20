package geosrs

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"testing"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/geoip"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDownloadRouteAndChangeDetection(t *testing.T) {
	require.Empty(t, DownloadRouteID(nil), "DownloadRouteID(nil)")
	require.Empty(t, DownloadRouteID(&model.Config{GeoIP: model.GeoIP{DownloadVia: model.TargetDirect}}), "DownloadRouteID(direct)")
	require.Equal(t, "wg0", DownloadRouteID(&model.Config{GeoIP: model.GeoIP{DownloadVia: "wg0"}}), "DownloadRouteID(wg0)")

	base := func(name, key string) *model.Config {
		return &model.Config{
			Connections: []model.Connection{{
				ID:        "wg0",
				Name:      name,
				Type:      model.ConnWireGuard,
				WireGuard: &model.WireGuard{PrivateKey: key},
			}},
			GeoIP: model.GeoIP{
				DownloadVia: "wg0",
				Databases: []model.GeoIPDatabase{
					{ID: "db1", URL: "https://geo.example/one.mmdb", Enabled: true},
					{ID: "db2", File: "/synthetic/local.mmdb", Enabled: false},
				},
			},
			DNS: model.DNS{
				Upstreams: []string{"https://dns.example/dns-query"},
				Bootstrap: map[string]string{"dns.example": "192.0.2.53"},
			},
		}
	}

	prev := base("Primary", "secret-1")
	renamed := base("Renamed", "secret-1")
	renamed.GeoIP.Databases[0], renamed.GeoIP.Databases[1] = renamed.GeoIP.Databases[1], renamed.GeoIP.Databases[0]
	renamed.GeoIP.Databases[0].Enabled = true
	require.False(t, DownloadChanged(prev, renamed), "display rename and database order/enablement should not trigger download change")

	rotated := base("Primary", "secret-2")
	require.True(t, DownloadChanged(prev, rotated), "connection credential change was not detected")

	bootstrapChanged := base("Primary", "secret-1")
	bootstrapChanged.DNS.Bootstrap["dns.example"] = "192.0.2.54"
	require.True(t, DownloadChanged(prev, bootstrapChanged), "DNS bootstrap change was not detected")

	urlChanged := base("Primary", "secret-1")
	urlChanged.GeoIP.Databases[0].URL = "https://geo.example/two.mmdb"
	require.True(t, DownloadChanged(prev, urlChanged), "database URL change was not detected")
}

func TestDownloadChangedSubscription(t *testing.T) {
	subCfg := func() *model.Config {
		return &model.Config{
			Subscriptions: []model.Subscription{
				{
					ID:              "feed",
					Name:            "Primary Feed",
					URL:             "https://feed.example/list",
					Mode:            model.SubscriptionManual,
					Selected:        "m1",
					ManualBackups:   []string{"m2"},
					AutoUpdate:      true,
					RefreshInterval: 600,
					UserAgent:       "Agent/1",
					SendHWID:        false,
				},
				{
					ID:   "other",
					Name: "Other Feed",
					URL:  "https://other.example/list",
					Mode: model.SubscriptionAuto,
				},
			},
			Connections: []model.Connection{
				{ID: "m1", Name: "Node 1", Subscription: "feed", Type: model.ConnLink, Link: "vless://one@192.0.2.1:443"},
				{ID: "m2", Name: "Node 2", Subscription: "feed", Type: model.ConnLink, Link: "vless://two@192.0.2.2:443"},
				{ID: "other-m1", Name: "Other Node", Subscription: "other", Type: model.ConnLink, Link: "vless://three@192.0.2.3:443"},
			},
			GeoIP: model.GeoIP{
				DownloadVia: "feed",
				Databases:   []model.GeoIPDatabase{{ID: "db1", URL: "https://geo.example/one.mmdb", Enabled: true}},
			},
			DNS: model.DNS{
				Upstreams: []string{"https://dns.example/dns-query"},
				Bootstrap: map[string]string{"dns.example": "192.0.2.53"},
			},
		}
	}

	for _, tc := range []struct {
		name string
		edit func(*model.Config)
		want bool
	}{
		{
			name: "non_routing_subscription_and_member_display_edits_ignored",
			edit: func(c *model.Config) {
				c.Subscriptions[0].Name = "Renamed Feed"
				c.Subscriptions[0].URL = "https://feed.example/updated"
				c.Subscriptions[0].AutoUpdate = false
				c.Subscriptions[0].RefreshInterval = 3600
				c.Subscriptions[0].UserAgent = "Agent/2"
				c.Subscriptions[0].SendHWID = true
				c.Connections[0].Name = "Renamed Node 1"
				c.Subscriptions[1].Disabled = true
				c.Connections[2].Link = "vless://changed@192.0.2.4:443"
			},
			want: false,
		},
		{
			name: "subscription_disabled_changed",
			edit: func(c *model.Config) { c.Subscriptions[0].Disabled = true },
			want: true,
		},
		{
			name: "subscription_mode_changed",
			edit: func(c *model.Config) {
				c.Subscriptions[0].Mode = model.SubscriptionAuto
				c.Subscriptions[0].Selected = ""
				c.Subscriptions[0].ManualBackups = nil
			},
			want: true,
		},
		{
			name: "subscription_selected_changed",
			edit: func(c *model.Config) { c.Subscriptions[0].Selected = "m2" },
			want: true,
		},
		{
			name: "subscription_selection_required_changed",
			edit: func(c *model.Config) {
				c.Subscriptions[0].SelectionRequired = true
				c.Subscriptions[0].Selected = ""
			},
			want: true,
		},
		{
			name: "subscription_manual_backups_changed",
			edit: func(c *model.Config) { c.Subscriptions[0].ManualBackups = nil },
			want: true,
		},
		{
			name: "member_added",
			edit: func(c *model.Config) {
				c.Connections = append(c.Connections, model.Connection{
					ID: "m3", Subscription: "feed", Type: model.ConnLink, Link: "vless://four@192.0.2.4:443",
				})
			},
			want: true,
		},
		{
			name: "member_removed",
			edit: func(c *model.Config) { c.Connections = append(c.Connections[:1], c.Connections[2:]...) },
			want: true,
		},
		{
			name: "member_reordered",
			edit: func(c *model.Config) { c.Connections[0], c.Connections[1] = c.Connections[1], c.Connections[0] },
			want: true,
		},
		{
			name: "member_credentials_changed",
			edit: func(c *model.Config) { c.Connections[0].Link = "vless://rotated@192.0.2.1:443" },
			want: true,
		},
		{
			name: "member_disabled_changed",
			edit: func(c *model.Config) { c.Connections[1].Disabled = true },
			want: true,
		},
		{
			name: "subscription_replaced_by_connection_same_id",
			edit: func(c *model.Config) {
				c.Subscriptions = c.Subscriptions[1:]
				c.Connections = []model.Connection{{ID: "feed", Type: model.ConnWireGuard}}
			},
			want: true,
		},
		{
			name: "subscription_removed_invalid_route",
			edit: func(c *model.Config) {
				c.Subscriptions = c.Subscriptions[1:]
			},
			want: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prev, next := subCfg(), subCfg()
			tc.edit(next)
			require.Equal(t, tc.want, DownloadChanged(prev, next), "DownloadChanged")
		})
	}
}

func TestDialableIPAndDNSConfig(t *testing.T) {
	require.True(t, DialableIP(netip.MustParseAddr("192.0.2.1"), true), "global IPv4 should be dialable when bound")
	require.True(t, DialableIP(netip.MustParseAddr("127.0.0.1"), false), "loopback should be dialable when unbound")
	require.False(t, DialableIP(netip.MustParseAddr("127.0.0.1"), true), "loopback must be rejected when bound")
	for _, raw := range []string{"0.0.0.0", "::", "224.0.0.1", "ff02::1", "fe80::1%eth0"} {
		assert.False(t, DialableIP(netip.MustParseAddr(raw), false), "non-unicast or zoned address %s should be rejected", raw)
	}

	cfg := DNSConfig(model.DNS{
		Upstreams: []string{
			"192.0.2.1",
			"tls://unpinned.example",
			"https://pinned.example/dns-query",
			"tls://[2001:db8::1]",
			"https://loopback.example/dns-query",
		},
		Bootstrap: map[string]string{
			"pinned.example":   "192.0.2.10",
			"loopback.example": "127.0.0.1",
		},
	}, true)
	require.Len(t, cfg.Upstreams, 2, "unexpected filtered DNS upstreams: %+v", cfg.Upstreams)
	require.Equal(t, "pinned.example", cfg.Upstreams[0].Host, "unexpected filtered DNS upstreams: %+v", cfg.Upstreams)
	require.Equal(t, "2001:db8::1", cfg.Upstreams[1].Host, "unexpected filtered DNS upstreams: %+v", cfg.Upstreams)
	require.True(t, cfg.RequireBootstrap, "unexpected filtered DNS upstreams: %+v", cfg.Upstreams)
}

func TestUsableDNSAnswerAndAnswerIPs(t *testing.T) {
	q := dns.Question{Name: "geo.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	okMsg := &dns.Msg{
		MsgHdr:   dns.MsgHdr{Rcode: dns.RcodeSuccess},
		Question: []dns.Question{q},
	}
	require.True(t, UsableDNSAnswer(q, okMsg), "valid DNS response rejected")
	trunc := okMsg.Copy()
	trunc.Truncated = true
	require.False(t, UsableDNSAnswer(q, trunc), "truncated DNS response accepted")
	servfail := okMsg.Copy()
	servfail.Rcode = dns.RcodeServerFailure
	require.False(t, UsableDNSAnswer(q, servfail), "SERVFAIL DNS response accepted")

	answer := []dns.RR{
		&dns.CNAME{Hdr: dns.RR_Header{Name: "geo.example.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET}, Target: "cdn.example."},
		&dns.A{Hdr: dns.RR_Header{Name: "cdn.example.", Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.ParseIP("192.0.2.1").To4()},
		&dns.A{Hdr: dns.RR_Header{Name: "cdn.example.", Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.ParseIP("192.0.2.1").To4()},
		&dns.A{Hdr: dns.RR_Header{Name: "other.example.", Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.ParseIP("192.0.2.9").To4()},
		&dns.A{Hdr: dns.RR_Header{Name: "cdn.example.", Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.ParseIP("192.0.2.2").To4()},
	}
	want := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}
	require.Equal(t, want, AnswerIPs(q, answer))
}

type stubRoundTripper struct{}

func (stubRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("stub")
}

func TestNewDirectClientAndDialIP(t *testing.T) {
	custom := &http.Client{Transport: stubRoundTripper{}}
	got, closeFn := NewDirectClient(t.Context(), custom)
	require.Same(t, custom, got, "nonstandard transport should pass through unchanged")
	require.Nil(t, closeFn, "nonstandard transport should pass through unchanged")

	lifetime, cancelLifetime := context.WithCancelCause(t.Context())
	cause := errors.New("route superseded")
	cancelLifetime(cause)
	std := &http.Client{Transport: &http.Transport{}}
	scoped, closeScoped := NewDirectClient(lifetime, std)
	defer closeScoped()
	tr := scoped.Transport.(*http.Transport)
	_, err := tr.DialContext(t.Context(), "tcp", "192.0.2.1:443")
	require.ErrorIs(t, err, cause, "canceled lifetime dial")

	_, err = DialIP(t.Context(), t.Context(), t.Context(), stubOutbound{}, false, netip.MustParseAddr("192.0.2.1"), 0)
	require.ErrorIs(t, err, geoip.ErrRouteDestination, "port 0 dial")
	_, err = DialIP(t.Context(), t.Context(), t.Context(), stubOutbound{}, true, netip.MustParseAddr("127.0.0.1"), 443)
	require.ErrorIs(t, err, geoip.ErrRouteDestination, "bound loopback dial")
	_, err = DialIP(t.Context(), lifetime, t.Context(), stubOutbound{}, false, netip.MustParseAddr("192.0.2.1"), 443)
	require.ErrorIs(t, err, cause, "canceled lifetime DialIP")
}

type stubOutbound struct {
	adapter.Outbound
}

func (stubOutbound) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, errors.New("unexpected dial")
}
