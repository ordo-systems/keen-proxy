package geosrs

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"testing"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/geoip"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

func TestDownloadRouteAndChangeDetection(t *testing.T) {
	if got := DownloadRouteID(nil); got != "" {
		t.Fatalf("DownloadRouteID(nil) = %q; want empty", got)
	}
	if got := DownloadRouteID(&model.Config{GeoIP: model.GeoIP{DownloadVia: model.TargetDirect}}); got != "" {
		t.Fatalf("DownloadRouteID(direct) = %q; want empty", got)
	}
	if got := DownloadRouteID(&model.Config{GeoIP: model.GeoIP{DownloadVia: "wg0"}}); got != "wg0" {
		t.Fatalf("DownloadRouteID(wg0) = %q; want wg0", got)
	}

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
	if DownloadChanged(prev, renamed) {
		t.Fatal("display rename and database order/enablement should not trigger download change")
	}

	rotated := base("Primary", "secret-2")
	if !DownloadChanged(prev, rotated) {
		t.Fatal("connection credential change was not detected")
	}

	bootstrapChanged := base("Primary", "secret-1")
	bootstrapChanged.DNS.Bootstrap["dns.example"] = "192.0.2.54"
	if !DownloadChanged(prev, bootstrapChanged) {
		t.Fatal("DNS bootstrap change was not detected")
	}

	urlChanged := base("Primary", "secret-1")
	urlChanged.GeoIP.Databases[0].URL = "https://geo.example/two.mmdb"
	if !DownloadChanged(prev, urlChanged) {
		t.Fatal("database URL change was not detected")
	}
}

func TestDialableIPAndDNSConfig(t *testing.T) {
	if !DialableIP(netip.MustParseAddr("192.0.2.1"), true) {
		t.Fatal("global IPv4 should be dialable when bound")
	}
	if !DialableIP(netip.MustParseAddr("127.0.0.1"), false) {
		t.Fatal("loopback should be dialable when unbound")
	}
	if DialableIP(netip.MustParseAddr("127.0.0.1"), true) {
		t.Fatal("loopback must be rejected when bound")
	}
	for _, raw := range []string{"0.0.0.0", "::", "224.0.0.1", "ff02::1", "fe80::1%eth0"} {
		if DialableIP(netip.MustParseAddr(raw), false) {
			t.Errorf("non-unicast or zoned address %s should be rejected", raw)
		}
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
	if len(cfg.Upstreams) != 2 || cfg.Upstreams[0].Host != "pinned.example" || cfg.Upstreams[1].Host != "2001:db8::1" || !cfg.RequireBootstrap {
		t.Fatalf("unexpected filtered DNS upstreams: %+v", cfg.Upstreams)
	}
}

func TestUsableDNSAnswerAndAnswerIPs(t *testing.T) {
	q := dns.Question{Name: "geo.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	okMsg := &dns.Msg{
		MsgHdr:   dns.MsgHdr{Rcode: dns.RcodeSuccess},
		Question: []dns.Question{q},
	}
	if !UsableDNSAnswer(q, okMsg) {
		t.Fatal("valid DNS response rejected")
	}
	trunc := okMsg.Copy()
	trunc.Truncated = true
	if UsableDNSAnswer(q, trunc) {
		t.Fatal("truncated DNS response accepted")
	}
	servfail := okMsg.Copy()
	servfail.Rcode = dns.RcodeServerFailure
	if UsableDNSAnswer(q, servfail) {
		t.Fatal("SERVFAIL DNS response accepted")
	}

	answer := []dns.RR{
		&dns.CNAME{Hdr: dns.RR_Header{Name: "geo.example.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET}, Target: "cdn.example."},
		&dns.A{Hdr: dns.RR_Header{Name: "cdn.example.", Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.ParseIP("192.0.2.1").To4()},
		&dns.A{Hdr: dns.RR_Header{Name: "cdn.example.", Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.ParseIP("192.0.2.1").To4()},
		&dns.A{Hdr: dns.RR_Header{Name: "other.example.", Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.ParseIP("192.0.2.9").To4()},
		&dns.A{Hdr: dns.RR_Header{Name: "cdn.example.", Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.ParseIP("192.0.2.2").To4()},
	}
	want := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}
	if got := AnswerIPs(q, answer); !reflect.DeepEqual(got, want) {
		t.Fatalf("AnswerIPs = %v; want %v", got, want)
	}
}

type stubRoundTripper struct{}

func (stubRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("stub")
}

func TestNewDirectClientAndDialIP(t *testing.T) {
	custom := &http.Client{Transport: stubRoundTripper{}}
	got, closeFn := NewDirectClient(t.Context(), custom)
	if got != custom || closeFn != nil {
		t.Fatalf("nonstandard transport should pass through unchanged: got=%p closeFnNonNil=%t", got, closeFn != nil)
	}

	lifetime, cancelLifetime := context.WithCancelCause(t.Context())
	cause := errors.New("route superseded")
	cancelLifetime(cause)
	std := &http.Client{Transport: &http.Transport{}}
	scoped, closeScoped := NewDirectClient(lifetime, std)
	defer closeScoped()
	tr := scoped.Transport.(*http.Transport)
	if _, err := tr.DialContext(t.Context(), "tcp", "192.0.2.1:443"); !errors.Is(err, cause) {
		t.Fatalf("canceled lifetime dial = %v; want %v", err, cause)
	}

	if _, err := DialIP(t.Context(), t.Context(), t.Context(), stubOutbound{}, false, netip.MustParseAddr("192.0.2.1"), 0); !errors.Is(err, geoip.ErrRouteDestination) {
		t.Fatalf("port 0 dial = %v; want ErrRouteDestination", err)
	}
	if _, err := DialIP(t.Context(), t.Context(), t.Context(), stubOutbound{}, true, netip.MustParseAddr("127.0.0.1"), 443); !errors.Is(err, geoip.ErrRouteDestination) {
		t.Fatalf("bound loopback dial = %v; want ErrRouteDestination", err)
	}
	if _, err := DialIP(t.Context(), lifetime, t.Context(), stubOutbound{}, false, netip.MustParseAddr("192.0.2.1"), 443); !errors.Is(err, cause) {
		t.Fatalf("canceled lifetime DialIP = %v; want %v", err, cause)
	}
}

type stubOutbound struct {
	adapter.Outbound
}

func (stubOutbound) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, errors.New("unexpected dial")
}
