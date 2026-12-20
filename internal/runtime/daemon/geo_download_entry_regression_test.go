package daemon

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/geoip"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
	"github.com/ordo-systems/keen-proxy/internal/runtime/geosrs"
)

func TestGeoDownloadEntryDialHost(t *testing.T) {
	const host = "Asset.Example"
	v4First := netip.MustParseAddr("192.0.2.1")
	v4Next := netip.MustParseAddr("192.0.2.2")
	v6 := netip.MustParseAddr("2001:db8::1")
	firstFailure := errors.New("first address unavailable")
	lastFailure := errors.New("last address unavailable")
	canceled := errors.New("update replaced while resolving")

	for _, tt := range []struct {
		name        string
		v4, v6      string
		connect     netip.Addr
		stop        bool
		wantQueries []string
		wantDials   []netip.Addr
		wantErr     error
		wantText    string
	}{
		{
			name: "ordered aliases and de-duplicated A before fallback to AAAA", v4: "chain", v6: "address",
			connect: v6, wantQueries: []string{"udp A", "udp AAAA"}, wantDials: []netip.Addr{v4First, v4Next, v6},
		},
		{
			name: "first successful dial ends lookup", v4: "chain", v6: "address",
			connect: v4First, wantQueries: []string{"udp A"}, wantDials: []netip.Addr{v4First},
		},
		{
			name: "last dial error wins over DNS error", v4: "chain", v6: "refused",
			wantQueries: []string{"udp A", "udp AAAA"}, wantDials: []netip.Addr{v4First, v4Next}, wantErr: lastFailure,
		},
		{
			name: "truncation and case-changed echoed question are rejected", v4: "truncated", v6: "case-changed",
			wantQueries: []string{"udp A", "tcp A", "udp AAAA"}, wantText: "usable AAAA answer (NOERROR)",
		},
		{
			name: "refusal survives an empty family", v4: "refused",
			wantQueries: []string{"udp A", "udp AAAA"}, wantText: "usable A answer (REFUSED)",
		},
		{
			name:        "no addresses in either family",
			wantQueries: []string{"udp A", "udp AAAA"}, wantText: "DNS returned no addresses for Asset.Example",
		},
		{
			name: "cancellation after reply takes precedence over answer", v4: "chain", stop: true,
			wantQueries: []string{"udp A"}, wantErr: canceled,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			var queries []string
			var wg sync.WaitGroup
			resolver := dnsfront.New(dnsfront.Config{
				Upstreams:        []model.Upstream{{Kind: model.UpstreamUDP, Host: "192.0.2.53", Port: 53}},
				RequireBootstrap: true,
				OnRoute: func(string) {
					if tt.stop {
						cancel(canceled)
					}
				},
				DialContext: func(_ context.Context, network, address string) (net.Conn, error) {
					if address != "192.0.2.53:53" {
						t.Errorf("unexpected resolver destination: %s", address)
					}
					client, peer := net.Pipe()
					_ = peer.SetDeadline(time.Now().Add(2 * time.Second))
					wg.Go(func() {
						defer peer.Close()
						var wire net.Conn = peer
						if network == "udp" {
							wire = geoEntryDatagram{peer}
						}
						link := &dns.Conn{Conn: wire, UDPSize: dns.DefaultMsgSize}
						q, err := link.ReadMsg()
						if err != nil {
							t.Errorf("read synthetic lookup: %v", err)
							return
						}
						if len(q.Question) != 1 || q.Question[0].Name != "asset.example." || q.Question[0].Qclass != dns.ClassINET {
							t.Errorf("invalid canonical question: %v", q.Question)
							return
						}
						kind := q.Question[0].Qtype
						queries = append(queries, network+" "+dns.TypeToString[kind])
						policy := tt.v4
						if kind == dns.TypeAAAA {
							policy = tt.v6
						}
						if err := link.WriteMsg(geoEntryDNSAnswer(q, policy)); err != nil {
							t.Errorf("write synthetic lookup: %v", err)
						}
					})
					return client, nil
				},
			})
			defer resolver.CloseIdle()

			accepted, peer := net.Pipe()
			defer accepted.Close()
			defer peer.Close()
			var dials []netip.Addr
			conn, err := geosrs.DialHost(ctx, resolver, host, func(addr netip.Addr) (net.Conn, error) {
				dials = append(dials, addr)
				switch addr {
				case tt.connect:
					return accepted, nil
				case v4Next:
					return nil, lastFailure
				default:
					return nil, firstFailure
				}
			})
			wg.Wait()
			if !slices.Equal(queries, tt.wantQueries) || !slices.Equal(dials, tt.wantDials) {
				t.Errorf("queries %v, dials %v; want %v, %v", queries, dials, tt.wantQueries, tt.wantDials)
			}
			if tt.connect.IsValid() {
				if err != nil || conn != accepted {
					t.Errorf("dial did not transfer the accepted connection: conn=%T, err=%v", conn, err)
				}
			} else if conn != nil || !geoEntryErrorMatches(err, tt.wantErr, tt.wantText) {
				t.Errorf("dial returned conn=%T, err=%v; want nil and %v %q", conn, err, tt.wantErr, tt.wantText)
			}
		})
	}
}

// The UDP fixture preserves a single DNS message per write; the same pipe
// without the wrapper uses DNS stream framing for the truncation retry.
type geoEntryDatagram struct{ net.Conn }

func (c geoEntryDatagram) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := c.Read(p)
	return n, c.RemoteAddr(), err
}

func (c geoEntryDatagram) WriteTo(p []byte, _ net.Addr) (int, error) { return c.Write(p) }

func geoEntryDNSAnswer(q *dns.Msg, policy string) *dns.Msg {
	r := new(dns.Msg).SetReply(q)
	switch policy {
	case "chain":
		r.Answer = []dns.RR{
			&dns.A{Hdr: geoEntryRR("glue.example.", dns.TypeA), A: net.IPv4(192, 0, 2, 99)},
			&dns.CNAME{Hdr: geoEntryRR("asset.example.", dns.TypeCNAME), Target: "alias.example."},
			&dns.A{Hdr: geoEntryRR("asset.example.", dns.TypeA), A: net.IPv4(192, 0, 2, 98)},
			&dns.A{Hdr: geoEntryRR("alias.example.", dns.TypeA), A: net.IPv4(192, 0, 2, 1)},
			&dns.A{Hdr: geoEntryRR("ALIAS.example.", dns.TypeA), A: net.IPv4(192, 0, 2, 1)},
			&dns.A{Hdr: geoEntryRR("alias.example.", dns.TypeA), A: net.IPv4(192, 0, 2, 2)},
		}
	case "address":
		r.Answer = []dns.RR{&dns.AAAA{Hdr: geoEntryRR("asset.example.", dns.TypeAAAA), AAAA: net.ParseIP("2001:db8::1")}}
	case "truncated":
		r.Truncated = true
		r.Answer = []dns.RR{&dns.A{Hdr: geoEntryRR("asset.example.", dns.TypeA), A: net.IPv4(192, 0, 2, 96)}}
	case "case-changed":
		r.Question[0].Name = "ASSET.example."
		r.Answer = []dns.RR{&dns.AAAA{Hdr: geoEntryRR("asset.example.", dns.TypeAAAA), AAAA: net.ParseIP("2001:db8::97")}}
	case "refused":
		r.Rcode = dns.RcodeRefused
		r.Answer = []dns.RR{&dns.A{Hdr: geoEntryRR("asset.example.", dns.TypeA), A: net.IPv4(192, 0, 2, 95)}}
	}
	return r
}

func geoEntryRR(name string, kind uint16) dns.RR_Header {
	return dns.RR_Header{Name: name, Rrtype: kind, Class: dns.ClassINET, Ttl: 30}
}

func TestGeoDownloadEntryOpenGuards(t *testing.T) {
	const selected = "fixture-exit"
	const feed = "fixture-feed"
	canceled := errors.New("update replaced")
	stopped, stop := context.WithCancel(t.Context())
	stop()
	for _, tt := range []struct {
		name, route string
		set         func(*Daemon, *geoUpdate, *model.Config)
		wantErr     error
		wantText    string
	}{
		{"cancellation precedes stopped daemon", "missing", func(d *Daemon, a *geoUpdate, _ *model.Config) {
			d.closed = true
			a.cancel(canceled)
		}, canceled, ""},
		{"shutdown precedes supersession", "missing", func(d *Daemon, _ *geoUpdate, _ *model.Config) {
			d.closed, d.geoUpdate = true, nil
		}, context.Canceled, ""},
		{"stopped run precedes supersession", "missing", func(d *Daemon, _ *geoUpdate, _ *model.Config) {
			d.runCtx, d.geoUpdate = stopped, nil
		}, context.Canceled, ""},
		{"supersession precedes stopped engine", "missing", func(d *Daemon, a *geoUpdate, _ *model.Config) {
			d.geoUpdate, a.engineCtx = nil, stopped
		}, errGeoSuperseded, ""},
		{"stopped engine precedes route validation", "missing", func(_ *Daemon, a *geoUpdate, _ *model.Config) {
			a.engineCtx = stopped
		}, errGeoEngineClosed, ""},
		{"unknown profile precedes startup gate", "missing", func(d *Daemon, _ *geoUpdate, _ *model.Config) {
			d.apply.startupBlocked = make(chan struct{})
		}, nil, `unknown connection "missing"`},
		{"block is not a download route", "block", nil, nil, `"block" is not a download route`},
		{"disabled precedes readiness", selected, func(d *Daemon, _ *geoUpdate, cfg *model.Config) {
			d.apply.startupBlocked = make(chan struct{})
			cfg.Connections[0].Disabled = true
		}, nil, `"fixture-exit" is disabled`},
		{"startup blocked", selected, func(d *Daemon, _ *geoUpdate, _ *model.Config) {
			d.apply.startupBlocked = make(chan struct{})
		}, nil, `"fixture-exit" is not running`},
		{"rollback pending", selected, func(d *Daemon, _ *geoUpdate, cfg *model.Config) {
			d.apply.rollbackPending = cfg
		}, nil, `"fixture-exit" is not running`},
		{"dependencies pending", selected, func(d *Daemon, _ *geoUpdate, _ *model.Config) {
			d.dependenciesPending = true
		}, nil, `"fixture-exit" is not running`},
		{"no active engine", selected, nil, nil, `"fixture-exit" is not running`},
		{"disabled subscription precedes readiness", feed, func(d *Daemon, _ *geoUpdate, cfg *model.Config) {
			d.apply.startupBlocked = make(chan struct{})
			cfg.Subscriptions[0].Disabled = true
		}, nil, `GeoIP download subscription "fixture-feed" is disabled`},
		{"selection required subscription precedes readiness", feed, func(d *Daemon, _ *geoUpdate, cfg *model.Config) {
			d.apply.startupBlocked = make(chan struct{})
			cfg.Subscriptions[0].Mode = model.SubscriptionManual
			cfg.Subscriptions[0].SelectionRequired = true
		}, nil, `GeoIP download subscription "fixture-feed" requires selecting a connection`},
		{"subscription startup blocked", feed, func(d *Daemon, _ *geoUpdate, _ *model.Config) {
			d.apply.startupBlocked = make(chan struct{})
		}, nil, `GeoIP download subscription "fixture-feed" is not running`},
		{"subscription no active engine", feed, nil, nil, `GeoIP download subscription "fixture-feed" is not running`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d, a := geoEntryAttempt(t, &http.Client{Transport: geoEntryRoundTripper{}})
			cfg := &model.Config{
				GeoIP:         model.GeoIP{DownloadVia: tt.route},
				Connections:   []model.Connection{{ID: selected, Type: model.ConnWireGuard}},
				Subscriptions: []model.Subscription{{ID: feed, Mode: model.SubscriptionAuto}},
			}
			if tt.set != nil {
				tt.set(d, a, cfg)
			}
			initialEngine := a.engineCtx
			open := d.geoUpdateOptions(a, cfg).OpenClient
			client, err := open()
			if client != nil || !geoEntryErrorMatches(err, tt.wantErr, tt.wantText) {
				t.Errorf("open returned client=%t, err=%v; want nil and %v %q", client != nil, err, tt.wantErr, tt.wantText)
			}
			if a.close != nil || a.engineCtx != initialEngine {
				t.Error("rejected open acquired transport ownership")
			}
		})
	}
}

func TestGeoDownloadEntryOpenDirect(t *testing.T) {
	for _, cfg := range []*model.Config{nil, {}, {GeoIP: model.GeoIP{DownloadVia: "direct"}}} {
		base := &http.Client{Transport: geoEntryRoundTripper{}}
		d, a := geoEntryAttempt(t, base)
		d.apply.startupBlocked = make(chan struct{})
		client, err := d.geoUpdateOptions(a, cfg).OpenClient()
		if err != nil || client != base || a.close != nil || a.engineCtx != nil {
			t.Errorf("direct fallback did not borrow the injected client (config present=%t): err=%v", cfg != nil, err)
		}
	}
}

func TestGeoDownloadEntryOpenDirectOwnsTransport(t *testing.T) {
	left, peer := net.Pipe()
	t.Cleanup(func() { left.Close(); peer.Close() })
	_ = peer.SetDeadline(time.Now().Add(2 * time.Second))
	serverResult := make(chan error, 1)
	go func() {
		r := bufio.NewReader(peer)
		req, err := http.ReadRequest(r)
		if err == nil && (req.Host != "asset.example" || req.URL.Path != "/fixture") {
			err = errors.New("unexpected in-memory HTTP request")
		}
		if err == nil {
			_, err = io.WriteString(peer, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody")
		}
		if err == nil {
			_, err = r.ReadByte()
		}
		serverResult <- err
	}()
	base := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) { return left, nil },
	}}
	d, a := geoEntryAttempt(t, base)
	open := d.geoUpdateOptions(a, &model.Config{}).OpenClient
	client, err := open()
	if err != nil || client == nil || client == base || client.Transport == base.Transport ||
		client.Timeout != 2*time.Second || a.close == nil || a.engineCtx != nil {
		t.Fatalf("direct open did not own a scoped client: client=%t, err=%v", client != nil, err)
	}
	if again, err := open(); err != nil || again != client {
		t.Fatalf("same attempt did not reuse its client: err=%v", err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://asset.example/fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK || string(body) != "body" {
		t.Errorf("client got status=%d body=%q read error=%v", resp.StatusCode, body, err)
	}
	a.close()
	if err := <-serverResult; !errors.Is(err, io.EOF) {
		t.Errorf("attempt cleanup did not close the idle transport: %v", err)
	}
	cause := errors.New("download route changed")
	a.cancel(cause)
	conn, err := client.Transport.(*http.Transport).DialContext(t.Context(), "tcp", "asset.example:80")
	if conn != nil || !errors.Is(err, cause) {
		t.Errorf("canceled attempt dial returned conn=%T err=%v; want its cancellation cause", conn, err)
	}
}

func geoEntryAttempt(t *testing.T, client *http.Client) (*Daemon, *geoUpdate) {
	t.Helper()
	ctx, cancel := context.WithCancelCause(t.Context())
	t.Cleanup(func() { cancel(nil) })
	a := &geoUpdate{ctx: ctx, cancel: cancel}
	return &Daemon{
		geoRuntime: geoRuntime{
			geoUpdate: a,
			geoStore:  &geoip.Store{Client: client},
		},
	}, a
}

type geoEntryRoundTripper struct{}

func (geoEntryRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("unexpected request through injected client")
}

func geoEntryErrorMatches(err, want error, text string) bool {
	if want != nil {
		return errors.Is(err, want)
	}
	return err != nil && strings.Contains(err.Error(), text)
}
