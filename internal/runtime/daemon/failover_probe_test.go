package daemon

import (
	"context"
	"errors"
	"fmt"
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
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFailoverPickPriorityRegression(t *testing.T) {
	const downAfter, upAfter = 30 * time.Second, time.Minute
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	ready := &health{known: true, ok: true, since: now.Add(-upAfter)}
	warming := &health{known: true, ok: true, since: now.Add(-upAfter + time.Nanosecond)}
	down := &health{known: true, since: now.Add(-downAfter)}
	failing := &health{known: true, since: now.Add(-downAfter + time.Nanosecond)}
	unknown := &health{known: true, ok: true, unknown: true, since: now.Add(-time.Hour)}
	for _, tt := range []struct {
		name  string
		chain []string
		cur   string
		hs    map[string]*health
		want  string
	}{
		{"empty chain blocks", nil, "active", nil, model.TargetBlock},
		{"removed active starts at first member", []string{"a", "b"}, "removed", map[string]*health{"b": ready}, "a"},
		{"removed active tests the default for failure", []string{"a", "b"}, "removed", map[string]*health{"a": down, "b": warming}, "b"},
		{"one nanosecond before down threshold", []string{"a", "b"}, "a", map[string]*health{"a": failing, "b": ready}, "a"},
		{"first responsive wins at down threshold", []string{"a", "b", "c"}, "a", map[string]*health{"a": down, "b": warming, "c": ready}, "b"},
		{"unknown success is not responsive", []string{"a", "b", "c"}, "a", map[string]*health{"a": down, "b": unknown}, "a"},
		{"first recovered wins at up threshold", []string{"a", "b", "c"}, "c", map[string]*health{"a": ready, "b": ready}, "a"},
		{"keep waiting one nanosecond before up threshold", []string{"a", "b"}, "b", map[string]*health{"a": warming}, "b"},
		{"lower priority cannot preempt", []string{"a", "b", "c"}, "b", map[string]*health{"c": ready}, "b"},
		{"direct can preempt without a health sample", []string{model.TargetDirect, "b"}, "b", nil, model.TargetDirect},
		{"direct remains usable despite a failure record", []string{"a", model.TargetDirect}, model.TargetDirect, map[string]*health{"a": warming, model.TargetDirect: down}, model.TargetDirect},
		{"last matching active position defines priority prefix", []string{"a", "b", "a"}, "a", map[string]*health{"b": ready}, "b"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, pick(tt.chain, tt.cur, tt.hs, now, downAfter, upAfter), "selected")
		})
	}
}

func TestFailoverProbeAdmissionRegression(t *testing.T) {
	// No engine, resolver, or socket is started. An intentionally stale target
	// distinguishes the connection-admission error from a DNS diagnostic.
	d := &Daemon{failover: failoverRuntime{probeTargetGeneration: 2}}
	target := probeTarget{rawURL: "http://probe.invalid/", host: "probe.invalid", generation: 1}
	d.live.Store(&model.Config{
		Connections: []model.Connection{
			{ID: "offline"},
			{ID: "disabled", Disabled: true},
			{ID: "paused", Subscription: "feed"},
		},
		Subscriptions: []model.Subscription{{ID: "feed", Disabled: true}},
	})
	for _, id := range []string{"offline", "disabled", "paused", "not-configured"} {
		t.Run(id, func(t *testing.T) {
			latency, err := d.probeTarget(context.Background(), id, target)
			require.Zero(t, latency, "rejected probe should report no latency")
			require.EqualError(t, err, "connection is not running", "rejected probe")
		})
	}
}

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
			assert.True(t, got == want, "address = %+v, want %+v", got, want)
			assert.Equal(t, wantDials, dials, "dials")
			if tc.cancel && !tc.reuse {
				assert.ErrorIs(t, err, cancelCause, "cancellation cause lost")
			}
			assertProbeResolutionCause(t, err, host, tc.wantCause)
			if tc.clear {
				retained = probeAddress{}
			}
			assert.True(t, d.failover.probeAddr == retained, "retained answer = %+v, want %+v", d.failover.probeAddr, retained)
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
					assert.Fail(t, "probe lookup did not stop")
				}
			})
			var routeTime time.Time
			select {
			case routeTime = <-arrived:
			case got := <-done:
				close(received)
				require.FailNowf(t, "lookup finished before delivering the in-memory reply", "%+v, %v", got.addr, got.err)
			case <-ctx.Done():
				require.FailNow(t, "lookup did not deliver an in-memory reply")
			}
			if tc.changeGen || tc.changeDNS {
				require.True(t, d.mu.TryLock(), "protected DNS lookup retained the daemon lock")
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
					require.FailNow(t, "route bookkeeping budget exhausted")
				}
			}
			close(release)
			var got resolution
			select {
			case got = <-done:
				close(received)
			case <-time.After(5 * time.Second):
				require.FailNow(t, "lookup did not complete after releasing route bookkeeping")
			}
			assertProbeResolutionCause(t, got.err, host, tc.wantCause)
			if tc.cancel && !tc.changeGen && !tc.changeDNS {
				assert.ErrorIs(t, got.err, cancelCause, "cancellation cause lost")
			}
			want := probeAddress{resolver: resolver}
			if tc.changeGen || tc.changeDNS {
				want = probeAddress{}
			}
			retained := d.failover.probeAddr
			switch {
			case !tc.wantRetain:
				assert.True(t, retained == old, "discarded reply changed retained answer: got %+v, want %+v", retained, old)
			default:
				assert.Equal(t, name, retained.name, "retained answer = %+v", retained)
				assert.Equal(t, resolvedIP, retained.ip, "retained answer = %+v", retained)
				assert.Same(t, resolver, retained.resolver, "retained answer = %+v", retained)
				if tc.ttl == 0 {
					assert.True(t, retained.expires.IsZero(), "zero TTL gained expiry %v", retained.expires)
				} else {
					lifetime := time.Duration(tc.ttl) * time.Second
					assert.False(t, retained.expires.Before(start.Add(lifetime)), "expiry %v is not from receipt within [%v, %v]", retained.expires, start.Add(lifetime), routeTime.Add(lifetime))
					assert.False(t, retained.expires.After(routeTime.Add(lifetime)), "expiry %v is not from receipt within [%v, %v]", retained.expires, start.Add(lifetime), routeTime.Add(lifetime))
				}
				if tc.wantCause == "" {
					want = retained
				}
			}
			assert.True(t, got.addr == want, "lookup address = %+v, want %+v", got.addr, want)
		})
	}
}

func assertProbeResolutionCause(t *testing.T, err error, host, cause string) {
	t.Helper()
	if cause == "" {
		assert.NoError(t, err, "expected a usable address")
		return
	}
	var dnsErr *probeDNSError
	if assert.ErrorAs(t, err, &dnsErr, "resolution error = %v; want a DNS failure for %s caused by %q", err, host, cause) {
		assert.Equal(t, host, dnsErr.Host, "resolution error = %v", err)
		assert.EqualError(t, dnsErr.Cause, cause, "resolution error = %v", err)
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
				assert.Fail(t, "in-memory DNS exchange did not stop")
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
			if !assert.NoError(t, q.Unpack(buf[:n]), "in-memory query could not be decoded") {
				return
			}
			if !assert.Equal(t, []dns.Question{{Name: name, Qtype: dns.TypeA, Qclass: dns.ClassINET}}, q.Question, "in-memory DNS question") {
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
			assert.NoError(t, err, "in-memory DNS reply failed")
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
			assert.True(t, got == want, "recovery target = %+v, want %+v", got, want)
			assert.Equal(t, tc.want, members, "recovery members")
			assert.True(t, d.failover.probeAddr == retained, "recovery changed retained answer: got %+v, want %+v", d.failover.probeAddr, retained)
			for i := range members {
				members[i] = "changed by probe cycle"
			}
			assert.Equal(t, tc.ids, input, "recovery members alias probed IDs")
			assert.Equal(t, order, d.failover.chainsLocked()[0].Chain, "recovery members alias configured order")
		})
	}
}

func TestProbeAllWithTimeoutsOfflineRegression(t *testing.T) {
	const timeout = time.Minute
	const literalURL = "http://192.0.2.41/probe"
	ids := []string{"backup", "unconfigured", "primary"}

	t.Run("no_members_skip_target_resolution", func(t *testing.T) {
		retained := probeAddress{name: "probe.invalid.", ip: netip.MustParseAddr("192.0.2.41")}
		d := &Daemon{failover: failoverRuntime{probeAddr: retained}}
		got := d.probeAllWithTimeouts(t.Context(), nil, literalURL, 0, timeout, timeout)
		require.NotNil(t, got, "empty cycle: want a nonnil empty map")
		require.Empty(t, got, "empty cycle: want a nonnil empty map")
		require.Equal(t, retained, d.failover.probeAddr, "empty cycle: want untouched address")
	})

	for _, tt := range []struct {
		name, url, want string
	}{
		{"malformed_url_is_a_known_error_for_every_member", "not-a-url", "expected an http:// or https:// URL with a host"},
		{"literal_target_collects_each_offline_member", literalURL, "connection is not running"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := &Daemon{}
			got := d.probeAllWithTimeouts(t.Context(), ids, tt.url, 0, timeout, timeout)
			require.Len(t, got, len(ids), "results=%v; want one result for each of %v", got, ids)
			for _, id := range ids {
				r := got[id]
				assert.EqualError(t, r.err, tt.want, "%s: result=%+v", id, r)
				assert.False(t, r.unknown, "%s: result=%+v", id, r)
				assert.Zero(t, r.latency, "%s: result=%+v", id, r)
				assert.Equal(t, recoveryNone, r.recovery, "%s: result=%+v", id, r)
			}
		})
	}

	cancelCause := errors.New("fixture cycle canceled")
	for _, tt := range []struct {
		name, wantCause string
		cancel          bool
	}{
		{"active_cycle_records_recovery_for_eligible_members", "protected DNS returned SERVFAIL", false},
		{"canceled_cycle_keeps_unknown_without_recovery", "fixture cycle canceled", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// No listeners, upstreams or fallback: protected resolution fails in memory.
			dns := dnsfront.New(dnsfront.Config{})
			t.Cleanup(func() { _ = dns.Close() })
			cfg := &model.Config{
				DNS:         model.DNS{Route: "connection", Connection: "primary"},
				Connections: []model.Connection{{ID: "primary"}, {ID: "backup"}},
			}
			retained := probeAddress{
				name: "probe.invalid.", ip: netip.MustParseAddr("192.0.2.41"), resolver: dns, expires: time.Unix(1, 0),
			}
			d := &Daemon{
				cfg:                 cfg,
				interceptionRuntime: interceptionRuntime{dns: dns},
				failover: failoverRuntime{
					probeAddr: retained,
					chains:    []compile.FailoverChain{{ID: "primary", Chain: []string{"primary", "backup"}}},
				},
			}
			d.live.Store(cfg) // Configured members, but the engine is not running.
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			if tt.cancel {
				cancel(cancelCause)
			}
			input := slices.Clone(ids)
			got := d.probeAllWithTimeouts(ctx, input, "http://probe.invalid/probe", 0, timeout, timeout)
			require.Len(t, got, len(ids), "results=%v; want all IDs", got)
			require.Equal(t, ids, input, "probeAllWithTimeouts mutated input")
			require.Equal(t, retained, d.failover.probeAddr, "probeAllWithTimeouts changed retained address")
			for _, id := range ids {
				r := got[id]
				wantRecovery := recoveryNone
				if !tt.cancel && (id == "primary" || id == "backup") {
					wantRecovery = recoveryFailed
				}
				assertProbeResolutionCause(t, r.err, "probe.invalid", tt.wantCause)
				assert.True(t, r.unknown, "%s: result=%+v", id, r)
				assert.Zero(t, r.latency, "%s: result=%+v", id, r)
				assert.Equal(t, wantRecovery, r.recovery, "%s: result=%+v", id, r)
				if tt.cancel {
					assert.ErrorIs(t, r.err, cancelCause, "%s: result=%+v", id, r)
				}
			}
		})
	}
}

func TestProbeAnswerIPRegression(t *testing.T) {
	const root = "probe.invalid."
	const end = "end.probe.invalid."
	q := dns.Question{Name: root, Qtype: dns.TypeA, Qclass: dns.ClassINET}
	alias := func(from, to string, ttl uint32) *dns.CNAME {
		return &dns.CNAME{Hdr: dns.RR_Header{Name: from, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: ttl}, Target: to}
	}
	addr := func(owner string, class uint16, ttl uint32, last byte) *dns.A {
		return &dns.A{Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeA, Class: class, Ttl: ttl}, A: net.IPv4(192, 0, 2, last)}
	}
	chain := func(hops int) []dns.RR {
		records := make([]dns.RR, 0, hops+1)
		name := root
		for i := 1; i <= hops; i++ {
			next := fmt.Sprintf("hop-%d.probe.invalid.", i)
			records = append(records, alias(name, next, 60))
			name = next
		}
		return append(records, addr(name, dns.ClassINET, 10, 30))
	}
	for _, tt := range []struct {
		name string
		rr   []dns.RR
		want netip.Addr
		ttl  uint32
	}{
		{
			name: "first_address_wins_but_later_matching_A_limits_TTL",
			rr: []dns.RR{
				addr("other.invalid.", dns.ClassINET, 0, 99),
				addr(end, dns.ClassCHAOS, 0, 98),
				addr("END.Probe.Invalid.", dns.ClassINET, 90, 21),
				addr(end, dns.ClassINET, 15, 20),
				alias(root, end, 30),
			},
			want: netip.MustParseAddr("192.0.2.21"), ttl: 15,
		},
		{
			name: "opposite_address_order_and_short_alias",
			rr:   []dns.RR{addr(end, dns.ClassINET, 15, 20), addr(end, dns.ClassINET, 90, 21), alias(root, end, 5)},
			want: netip.MustParseAddr("192.0.2.20"), ttl: 5,
		},
		{
			name: "last_permitted_owner_is_resolved",
			rr:   chain(15), want: netip.MustParseAddr("192.0.2.30"), ttl: 10,
		},
		{name: "terminal_address_beyond_owner_limit_is_not_used", rr: chain(16)},
		{name: "alias_cycle_returns_no_address_or_lifetime", rr: []dns.RR{alias(root, end, 30), alias(end, root, 40)}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, ttl := probeAnswerIP(q, tt.rr)
			assert.Equal(t, tt.want, got, "probeAnswerIP address")
			assert.Equal(t, tt.ttl, ttl, "probeAnswerIP TTL")
		})
	}
}
