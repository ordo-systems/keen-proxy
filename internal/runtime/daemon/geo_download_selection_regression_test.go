package daemon

import (
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"testing"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/geosrs"
)

func TestGeoDNSAnswerCandidatesRegression(t *testing.T) {
	const origin = "geo.example."
	a := func(owner, address string) *dns.A {
		ip := net.ParseIP(address)
		if ip != nil {
			ip = ip.To4()
		}
		return &dns.A{Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: ip}
	}
	cname := func(owner, target string) *dns.CNAME {
		return &dns.CNAME{Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeCNAME, Class: dns.ClassINET}, Target: target}
	}
	check := func(t *testing.T, kind uint16, answer []dns.RR, addresses ...string) {
		t.Helper()
		var want []netip.Addr
		for _, address := range addresses {
			want = append(want, netip.MustParseAddr(address))
		}
		q := dns.Question{Name: origin, Qtype: kind, Qclass: dns.ClassINET}
		if got := geosrs.AnswerIPs(q, answer); !reflect.DeepEqual(got, want) {
			t.Fatalf("answer candidates = %v, want %v", got, want)
		}
	}

	t.Run("empty", func(t *testing.T) {
		check(t, dns.TypeA, nil)
	})
	t.Run("alias_owner_class_order_and_normalization", func(t *testing.T) {
		const terminal = "terminal.example."
		wrongClass := a(terminal, "192.0.2.90")
		wrongClass.Hdr.Class = dns.ClassCHAOS
		wrongAlias := cname(terminal, "other.example.")
		wrongAlias.Hdr.Class = dns.ClassCHAOS
		dup := a(terminal, "192.0.2.20")
		dup.A = net.ParseIP("::ffff:192.0.2.20")
		malformed := a(terminal, "192.0.2.30")
		malformed.A = net.IP{192, 0, 2}
		check(t, dns.TypeA, []dns.RR{
			a("other.example.", "192.0.2.80"),
			a(origin, "192.0.2.70"),
			cname("GEO.example.", "earlier.example."),
			a("earlier.example.", "192.0.2.60"),
			a("TERMINAL.example.", "192.0.2.20"),
			wrongClass, malformed, dup,
			&dns.AAAA{Hdr: dns.RR_Header{Name: terminal, Rrtype: dns.TypeAAAA, Class: dns.ClassINET}, AAAA: net.ParseIP("2001:db8::1")},
			a(terminal, "192.0.2.10"),
			cname(origin, "hop.example."),
			cname("HOP.example.", terminal),
			wrongAlias,
		}, "192.0.2.20", "192.0.2.10")
	})
	t.Run("aaaa_can_return_both_normalized_families", func(t *testing.T) {
		header := dns.RR_Header{Name: origin, Rrtype: dns.TypeAAAA, Class: dns.ClassINET}
		check(t, dns.TypeAAAA, []dns.RR{
			a(origin, "192.0.2.90"),
			&dns.AAAA{Hdr: header, AAAA: net.ParseIP("2001:db8::2")},
			&dns.AAAA{Hdr: header, AAAA: net.ParseIP("::ffff:192.0.2.3")},
			&dns.AAAA{Hdr: header, AAAA: net.ParseIP("2001:db8::1")},
		}, "2001:db8::2", "192.0.2.3", "2001:db8::1")
	})
	t.Run("alias_cycle_discards_addresses", func(t *testing.T) {
		check(t, dns.TypeA, []dns.RR{
			cname(origin, "other.example."),
			cname("other.example.", origin),
			a(origin, "192.0.2.1"),
		})
	})
	t.Run("alias_depth_limit", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			hops int
			want []string
		}{
			{"last_reachable", 15, []string{"192.0.2.1"}},
			{"first_unreachable", 16, nil},
		} {
			t.Run(tc.name, func(t *testing.T) {
				name := origin
				var answer []dns.RR
				for i := 1; i <= tc.hops; i++ {
					next := fmt.Sprintf("hop-%d.example.", i)
					answer = append(answer, cname(name, next))
					name = next
				}
				check(t, dns.TypeA, append(answer, a(name, "192.0.2.1")), tc.want...)
			})
		}
	})
	t.Run("candidate_limit_stops_scanning", func(t *testing.T) {
		var answer []dns.RR
		for i := 1; i <= 17; i++ {
			answer = append(answer, a(origin, fmt.Sprintf("192.0.2.%d", i)))
		}
		answer = append(answer, cname(origin, "too-late.example."), a("too-late.example.", "192.0.2.99"))
		check(t, dns.TypeA, answer, "192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4",
			"192.0.2.5", "192.0.2.6", "192.0.2.7", "192.0.2.8", "192.0.2.9", "192.0.2.10",
			"192.0.2.11", "192.0.2.12", "192.0.2.13", "192.0.2.14", "192.0.2.15", "192.0.2.16")
	})
}

func TestGeoDownloadInputChangesRegression(t *testing.T) {
	config := func(route string) *model.Config {
		return &model.Config{
			Connections: []model.Connection{
				{ID: "download", Type: model.ConnWireGuard, WireGuard: &model.WireGuard{PrivateKey: "fixture-key"}},
				{ID: "other", Type: model.ConnWireGuard, WireGuard: &model.WireGuard{PrivateKey: "other-fixture-key"}},
			},
			GeoIP: model.GeoIP{DownloadVia: route, Databases: []model.GeoIPDatabase{
				{ID: "remote", URL: "https://geo.example/db", Enabled: true},
				{ID: "local", File: "/synthetic/local.mmdb"},
			}},
			DNS: model.DNS{
				Upstreams: []string{"https://first.example/dns-query", "tls://second.example"},
				Bootstrap: map[string]string{"first.example": "192.0.2.1", "second.example": "192.0.2.2"},
			},
		}
	}
	for _, tc := range []struct {
		name  string
		route string
		edit  func(*model.Config)
		want  bool
	}{
		{name: "identical_selected_route", route: "download"},
		{name: "equivalent_direct_route_ignores_dns_and_tunnel_edits", route: "", edit: func(c *model.Config) {
			c.GeoIP.DownloadVia = model.TargetDirect
			c.DNS.Upstreams = nil
			c.DNS.Bootstrap = nil
			c.Connections[0].WireGuard.PrivateKey = "rotated-fixture-key"
		}},
		{name: "switch_to_direct", route: "download", edit: func(c *model.Config) {
			c.GeoIP.DownloadVia = model.TargetDirect
		}, want: true},
		{name: "select_tunnel", route: model.TargetDirect, edit: func(c *model.Config) {
			c.GeoIP.DownloadVia = "download"
		}, want: true},
		{name: "selected_connection_disabled", route: "download", edit: func(c *model.Config) {
			c.Connections[0].Disabled = true
		}, want: true},
		{name: "unselected_connection_edit", route: "download", edit: func(c *model.Config) {
			c.Connections[1].WireGuard.PrivateKey = "rotated-fixture-key"
		}},
		{name: "selected_route_no_longer_resolves", route: "download", edit: func(c *model.Config) {
			c.Connections = c.Connections[1:]
		}, want: true},
		{name: "dns_upstream_priority_changed", route: "download", edit: func(c *model.Config) {
			c.DNS.Upstreams[0], c.DNS.Upstreams[1] = c.DNS.Upstreams[1], c.DNS.Upstreams[0]
		}, want: true},
		{name: "dns_bootstrap_address_changed", route: "download", edit: func(c *model.Config) {
			c.DNS.Bootstrap["first.example"] = "192.0.2.3"
		}, want: true},
		{name: "ignore_listener_and_lan_resolver_settings", route: "download", edit: func(c *model.Config) {
			c.DNS.Listen = "192.0.2.8:53"
			c.DNS.Fallback = "192.0.2.9:53"
		}},
		{name: "database_priority_changed", route: model.TargetDirect, edit: func(c *model.Config) {
			c.GeoIP.Databases[0], c.GeoIP.Databases[1] = c.GeoIP.Databases[1], c.GeoIP.Databases[0]
		}},
		{name: "database_enabled_renamed_and_reclassified", route: "download", edit: func(c *model.Config) {
			c.GeoIP.Databases[1].Enabled = true
			c.GeoIP.Databases[1].Name = "Local categories"
			c.GeoIP.Databases[1].Kind = model.GeoIPKindCategory
		}},
		{name: "database_added", route: "download", edit: func(c *model.Config) {
			c.GeoIP.Databases = append(c.GeoIP.Databases, model.GeoIPDatabase{ID: "another", File: "/synthetic/other.mmdb"})
		}, want: true},
		{name: "database_removed", route: "download", edit: func(c *model.Config) {
			c.GeoIP.Databases = c.GeoIP.Databases[:1]
		}, want: true},
		{name: "database_id_changed", route: "download", edit: func(c *model.Config) {
			c.GeoIP.Databases[0].ID = "another"
		}, want: true},
		{name: "database_url_changed", route: "download", edit: func(c *model.Config) {
			c.GeoIP.Databases[0].URL = "https://geo.example/other"
		}, want: true},
		{name: "database_file_changed", route: "download", edit: func(c *model.Config) {
			c.GeoIP.Databases[1].File = "/synthetic/other.mmdb"
		}, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prev, next := config(tc.route), config(tc.route)
			if tc.edit != nil {
				tc.edit(next)
			}
			if got := geoDownloadChanged(prev, next); got != tc.want {
				t.Fatalf("download policy changed = %t, want %t", got, tc.want)
			}
		})
	}
	t.Run("no_previous_policy", func(t *testing.T) {
		if !geoDownloadChanged(nil, config(model.TargetDirect)) {
			t.Fatal("first policy was not recognized as a change")
		}
	})
	t.Run("subscription_route_changes", func(t *testing.T) {
		subConfig := func() *model.Config {
			c := config("feed")
			c.Subscriptions = []model.Subscription{{
				ID: "feed", Name: "Feed", URL: "https://feed.example/list",
				Mode: model.SubscriptionManual, Selected: "m1", ManualBackups: []string{"m2"},
			}}
			c.Connections = append(c.Connections,
				model.Connection{ID: "m1", Name: "One", Subscription: "feed", Type: model.ConnLink, Link: "vless://one@192.0.2.1:443"},
				model.Connection{ID: "m2", Name: "Two", Subscription: "feed", Type: model.ConnLink, Link: "vless://two@192.0.2.2:443"},
			)
			return c
		}
		for _, tc := range []struct {
			name string
			edit func(*model.Config)
			want bool
		}{
			{"cosmetic_subscription_and_member_edits", func(c *model.Config) {
				c.Subscriptions[0].Name = "Renamed"
				c.Subscriptions[0].URL = "https://feed.example/other"
				c.Subscriptions[0].AutoUpdate = true
				c.Subscriptions[0].RefreshInterval = 900
				c.Subscriptions[0].UserAgent = "Custom/1"
				c.Subscriptions[0].SendHWID = true
				c.Connections[2].Name = "Renamed One"
			}, false},
			{"subscription_disabled", func(c *model.Config) {
				c.Subscriptions[0].Disabled = true
			}, true},
			{"subscription_selected_member_changed", func(c *model.Config) {
				c.Subscriptions[0].Selected = "m2"
			}, true},
			{"subscription_member_credentials_changed", func(c *model.Config) {
				c.Connections[2].Link = "vless://rotated@192.0.2.1:443"
			}, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				prev, next := subConfig(), subConfig()
				tc.edit(next)
				if got := geoDownloadChanged(prev, next); got != tc.want {
					t.Fatalf("download policy changed = %t, want %t", got, tc.want)
				}
			})
		}
	})
}
