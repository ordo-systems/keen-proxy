package daemon

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
)

func TestFailoverProbeResolutionAdmission(t *testing.T) {
	const host = "PrObE.invalid"
	const name = "probe.invalid."
	const generation = 7
	cancelCause := errors.New("probe fixture canceled")

	for _, tc := range []struct {
		label, cacheName        string
		cacheAge                time.Duration
		stale, absent, replaced bool
		cancel, reuse, clear    bool
		wantCause               string
	}{
		{label: "old generation takes priority", cacheName: "other.invalid.", stale: true, absent: true, wantCause: "probe target changed"},
		{label: "old generation performs no lookup", cacheName: "other.invalid.", stale: true, wantCause: "probe target changed"},
		{label: "missing DNS clears a different name", cacheName: "other.invalid.", absent: true, clear: true, wantCause: "protected DNS is not running"},
		{label: "live answer survives failed lookup", cacheName: name, cacheAge: time.Minute, reuse: true},
		{label: "live answer survives canceled lookup", cacheName: name, cacheAge: time.Minute, cancel: true, reuse: true},
		{label: "expired answer only retained for recovery", cacheName: name, cacheAge: -time.Minute, wantCause: "protected DNS returned SERVFAIL"},
		{label: "transaction only answer is not reused", cacheName: name, wantCause: "protected DNS returned SERVFAIL"},
		{label: "answer from previous resolver is not reused", cacheName: name, cacheAge: time.Minute, replaced: true, wantCause: "protected DNS returned SERVFAIL"},
		{label: "new name clears retained answer", cacheName: "other.invalid.", cacheAge: time.Minute, clear: true, wantCause: "protected DNS returned SERVFAIL"},
		{label: "cancellation cause survives without usable answer", cacheName: name, cacheAge: -time.Minute, cancel: true, wantCause: cancelCause.Error()},
	} {
		t.Run(tc.label, func(t *testing.T) {
			dials := 0
			resolver := newProbeResolutionFixture(t, func(context.Context, string, string) (net.Conn, error) {
				dials++
				return nil, errors.New("synthetic transport unavailable")
			}, nil)
			if tc.absent {
				resolver = nil
			}
			retained := probeAddress{name: tc.cacheName, ip: netip.MustParseAddr("192.0.2.41"), resolver: resolver}
			if tc.cacheAge != 0 {
				retained.expires = time.Now().Add(tc.cacheAge)
			}
			if tc.replaced {
				retained.resolver = new(dnsfront.Server)
			}
			d := &Daemon{
				interceptionRuntime: interceptionRuntime{dns: resolver},
				failover: failoverRuntime{
					probeAddr:             retained,
					probeTargetGeneration: generation,
				},
			}
			requestGeneration := uint64(generation)
			if tc.stale {
				requestGeneration--
			}
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			if tc.cancel {
				cancel(cancelCause)
			}
			got, err := d.resolveProbeHost(ctx, host, requestGeneration)
			want := probeAddress{resolver: resolver}
			wantDials := 1
			switch {
			case tc.stale || tc.absent:
				want, wantDials = probeAddress{}, 0
			case tc.reuse:
				want = retained
			}
			if got != want || dials != wantDials {
				t.Errorf("address, dials = %+v, %d; want %+v, %d", got, dials, want, wantDials)
			}
			if tc.cancel && !tc.reuse && !errors.Is(err, cancelCause) {
				t.Errorf("cancellation cause lost: %v", err)
			}
			assertProbeResolutionCause(t, err, host, tc.wantCause)
			if tc.clear {
				retained = probeAddress{}
			}
			if d.failover.probeAddr != retained {
				t.Errorf("retained answer = %+v, want %+v", d.failover.probeAddr, retained)
			}
		})
	}
}

func TestFailoverProbeResolutionReceiptAndOwnership(t *testing.T) {
	const host, name = "PrObE.invalid", "probe.invalid."
	resolvedIP := netip.MustParseAddr("192.0.2.81")
	for _, tc := range []struct {
		label      string
		ttl        uint32
		delay      time.Duration
		changeGen  bool
		changeDNS  bool
		cancel     bool
		wantCause  string
		wantRetain bool
	}{
		{label: "new answer replaces live cache", ttl: 60, wantRetain: true},
		{label: "zero TTL answer is usable for this lookup", wantRetain: true},
		{label: "expiry starts before route bookkeeping", ttl: 1, delay: 1100 * time.Millisecond, wantCause: "protected DNS answer expired", wantRetain: true},
		{label: "generation change wins over replacement and cancellation", ttl: 60, changeGen: true, changeDNS: true, cancel: true, wantCause: "probe target changed"},
		{label: "resolver change wins over cancellation", ttl: 60, changeDNS: true, cancel: true, wantCause: "protected DNS resolver changed during lookup"},
		{label: "canceled reply does not replace retained address", ttl: 60, cancel: true, wantCause: "synthetic lookup canceled"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
			defer stop()
			ctx, cancel := context.WithCancelCause(ctx)
			defer cancel(nil)
			cancelCause := errors.New("synthetic lookup canceled")
			d := &Daemon{failover: failoverRuntime{probeTargetGeneration: 7}}
			arrived := make(chan time.Time, 1)
			release := make(chan struct{})
			d.dns = newProbeResolutionFixture(t, probeResolutionReply(t, name, resolvedIP, tc.ttl), func(string) {
				arrived <- time.Now()
				select {
				case <-release:
				case <-ctx.Done():
				}
			})
			resolver := d.dns
			old := probeAddress{name: name, resolver: resolver, ip: netip.MustParseAddr("192.0.2.41")}
			if !tc.cancel {
				old.expires = time.Now().Add(time.Minute)
			}
			d.failover.setProbeAddrLocked(old)
			type resolution struct {
				addr probeAddress
				err  error
			}
			done := make(chan resolution, 1)
			start := time.Now()
			go func() {
				addr, err := d.resolveProbeHost(ctx, host, 7)
				done <- resolution{addr, err}
			}()
			received := make(chan struct{})
			t.Cleanup(func() {
				stop()
				select {
				case <-received:
				case <-done:
				case <-time.After(5 * time.Second):
					t.Error("probe lookup did not stop")
				}
			})
			var routeTime time.Time
			select {
			case routeTime = <-arrived:
			case got := <-done:
				close(received)
				t.Fatalf("lookup finished before delivering the in-memory reply: %+v, %v", got.addr, got.err)
			case <-ctx.Done():
				t.Fatal("lookup did not deliver an in-memory reply")
			}
			if tc.changeGen || tc.changeDNS {
				if !d.mu.TryLock() {
					t.Fatal("protected DNS lookup retained the daemon lock")
				}
				if tc.changeGen {
					d.failover.probeTargetGeneration++
				}
				if tc.changeDNS {
					d.dns = new(dnsfront.Server)
				}
				d.mu.Unlock()
			}
			if tc.cancel {
				cancel(cancelCause)
			}
			if tc.delay != 0 {
				timer := time.NewTimer(tc.delay)
				defer timer.Stop()
				select {
				case <-timer.C:
				case <-ctx.Done():
					t.Fatal("route bookkeeping budget exhausted")
				}
			}
			close(release)
			var got resolution
			select {
			case got = <-done:
				close(received)
			case <-time.After(5 * time.Second):
				t.Fatal("lookup did not complete after releasing route bookkeeping")
			}
			assertProbeResolutionCause(t, got.err, host, tc.wantCause)
			if tc.cancel && !tc.changeGen && !tc.changeDNS && !errors.Is(got.err, cancelCause) {
				t.Errorf("cancellation cause lost: %v", got.err)
			}
			want := probeAddress{resolver: resolver}
			if tc.changeGen || tc.changeDNS {
				want = probeAddress{}
			}
			retained := d.failover.probeAddr
			switch {
			case !tc.wantRetain:
				if retained != old {
					t.Errorf("discarded reply changed retained answer to %+v, want %+v", retained, old)
				}
			default:
				if retained.name != name || retained.ip != resolvedIP || retained.resolver != resolver {
					t.Errorf("retained answer = %+v; want new answer for %s at %s from current resolver", retained, name, resolvedIP)
				}
				if tc.ttl == 0 {
					if !retained.expires.IsZero() {
						t.Errorf("zero TTL gained expiry %v", retained.expires)
					}
				} else {
					lifetime := time.Duration(tc.ttl) * time.Second
					if retained.expires.Before(start.Add(lifetime)) || retained.expires.After(routeTime.Add(lifetime)) {
						t.Errorf("expiry %v is not from receipt within [%v, %v]", retained.expires, start.Add(lifetime), routeTime.Add(lifetime))
					}
				}
				if tc.wantCause == "" {
					want = retained
				}
			}
			if got.addr != want {
				t.Errorf("lookup address = %+v, want %+v", got.addr, want)
			}
		})
	}
}

func assertProbeResolutionCause(t *testing.T, err error, host, cause string) {
	t.Helper()
	if cause == "" {
		if err != nil {
			t.Errorf("expected a usable address, got %v", err)
		}
		return
	}
	var dnsErr *probeDNSError
	if !errors.As(err, &dnsErr) || dnsErr.Host != host || dnsErr.Cause == nil || dnsErr.Cause.Error() != cause {
		t.Errorf("resolution error = %v; want a DNS failure for %s caused by %q", err, host, cause)
	}
}

func newProbeResolutionFixture(t *testing.T, dial func(context.Context, string, string) (net.Conn, error), onRoute func(string)) *dnsfront.Server {
	t.Helper()
	resolver := dnsfront.New(dnsfront.Config{
		Upstreams: []model.Upstream{{Kind: model.UpstreamUDP, Host: "192.0.2.53", Port: 53}},
		Timeout:   4 * time.Second, DialContext: dial, OnRoute: onRoute,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	t.Cleanup(func() { _ = resolver.Close() })
	return resolver
}

// probeResolutionReply exchanges DNS wire bytes over a socketless in-memory pipe.
func probeResolutionReply(t *testing.T, name string, ip netip.Addr, ttl uint32) func(context.Context, string, string) (net.Conn, error) {
	t.Helper()
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network != "udp" || addr != "192.0.2.53:53" {
			return nil, errors.New("unexpected synthetic resolver endpoint")
		}
		client, server := net.Pipe()
		if deadline, ok := ctx.Deadline(); ok {
			_ = server.SetDeadline(deadline)
		}
		done := make(chan struct{})
		t.Cleanup(func() {
			_ = client.Close()
			_ = server.Close()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Error("in-memory DNS exchange did not stop")
			}
		})
		go func() {
			defer close(done)
			defer server.Close()
			buf := make([]byte, dns.MaxMsgSize)
			n, err := server.Read(buf)
			if err != nil {
				return
			}
			q := new(dns.Msg)
			if err := q.Unpack(buf[:n]); err != nil {
				t.Errorf("in-memory query could not be decoded: %v", err)
				return
			}
			if !slices.Equal(q.Question, []dns.Question{{Name: name, Qtype: dns.TypeA, Qclass: dns.ClassINET}}) {
				t.Errorf("in-memory DNS question = %v, want A/IN for %s", q.Question, name)
				return
			}
			r := new(dns.Msg).SetReply(q)
			r.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
				A:   net.IP(ip.AsSlice()),
			}}
			reply, err := r.Pack()
			if err == nil {
				_, err = server.Write(reply)
			}
			if err != nil {
				t.Errorf("in-memory DNS reply failed: %v", err)
			}
		}()
		return client, nil
	}
}

func TestFailoverRecoveryProbeAdmission(t *testing.T) {
	const host, name = "PrObE.invalid", "probe.invalid."
	ip := netip.MustParseAddr("192.0.2.71")
	for _, tc := range []struct {
		label string
		ids   []string
		alter func(*Daemon, *probeTarget)
		want  []string
	}{
		{label: "retained answer uses ordered eligible probed VPNs",
			ids:  []string{"last", "disabled", model.TargetBlock, "active", "earlier", "unknown", model.TargetDirect, "next"},
			want: []string{"active", "next", "last"}},
		{label: "unprobed VPN is skipped", ids: []string{"last", "active"}, want: []string{"active", "last"}},
		{label: "active VPN was not probed", ids: []string{"last", "earlier", "next"}},
		{label: "no permitted backup was probed", ids: []string{"active", "earlier", "disabled", "unknown", model.TargetDirect, model.TargetBlock}},
		{label: "chain contains only its active tail", ids: []string{"last", "active", "next"},
			alter: func(d *Daemon, _ *probeTarget) { d.failover.setActiveLocked("earlier", "last") }},
		{label: "no active DNS chain", ids: []string{"active", "next"},
			alter: func(d *Daemon, _ *probeTarget) { d.cfg.DNS.Route = "direct" }},
		{label: "outdated cycle", ids: []string{"active", "next"}, alter: func(d *Daemon, _ *probeTarget) { d.failover.probeTargetGeneration++ }},
		{label: "no resolver even if pointers match", ids: []string{"active", "next"},
			alter: func(d *Daemon, p *probeTarget) { d.dns, p.addr.resolver = nil, nil }},
		{label: "resolver replaced", ids: []string{"active", "next"}, alter: func(d *Daemon, _ *probeTarget) { d.dns = new(dnsfront.Server) }},
		{label: "old hostname", ids: []string{"active", "next"}, alter: func(d *Daemon, _ *probeTarget) { d.failover.probeAddr.name = "old.invalid." }},
		{label: "no retained IP", ids: []string{"active", "next"}, alter: func(d *Daemon, _ *probeTarget) { d.failover.probeAddr.ip = netip.Addr{} }},
	} {
		t.Run(tc.label, func(t *testing.T) {
			resolver := new(dnsfront.Server)
			order := []string{"earlier", "active", "disabled", model.TargetDirect, "unknown", "next", model.TargetBlock, "last"}
			d := &Daemon{
				cfg: &model.Config{
					DNS: model.DNS{Route: "connection", Connection: "earlier"},
					Connections: []model.Connection{{ID: "earlier"}, {ID: "active"}, {ID: "next"}, {ID: "last"},
						{ID: "disabled", Disabled: true}},
				},
				interceptionRuntime: interceptionRuntime{dns: resolver},
				failover: failoverRuntime{
					probeTargetGeneration: 9,
					probeAddr:             probeAddress{name: name, ip: ip, resolver: resolver, expires: time.Unix(1, 0)},
					chains:                []compile.FailoverChain{{ID: "earlier", Tag: "fallback-earlier", Chain: slices.Clone(order)}},
					active:                map[string]string{"earlier": "active"},
				},
			}
			target := probeTarget{rawURL: "https://PrObE.invalid:8443/path", host: host, port: 8443,
				generation: 9, addr: probeAddress{resolver: resolver}}
			if tc.alter != nil {
				tc.alter(d, &target)
			}
			retained := d.failover.probeAddr
			input := slices.Clone(tc.ids)
			got, members := d.recoveryProbeTarget(target, input)
			want := target
			if tc.want != nil {
				want.addr.ip, want.recovery = ip, true
			}
			if got != want || (members == nil) != (tc.want == nil) || !slices.Equal(members, tc.want) {
				t.Errorf("recovery target, members = %+v, %v; want %+v, %v", got, members, want, tc.want)
			}
			if d.failover.probeAddr != retained {
				t.Errorf("recovery changed retained answer to %+v, want %+v", d.failover.probeAddr, retained)
			}
			for i := range members {
				members[i] = "changed by probe cycle"
			}
			if !slices.Equal(input, tc.ids) || !slices.Equal(d.failover.chainsLocked()[0].Chain, order) {
				t.Errorf("recovery members alias probed IDs %v or configured order %v", input, d.failover.chainsLocked()[0].Chain)
			}
		})
	}
}
