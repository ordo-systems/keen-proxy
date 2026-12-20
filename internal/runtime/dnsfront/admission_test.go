package dnsfront

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestAdmissionRejectsLateSocketAnswersAndObservations(t *testing.T) {
	var gate Admission
	var exchanges, observations atomic.Int32
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	s := startServer(t, Config{
		Admission: &gate,
		Upstreams: []model.Upstream{fakeUpstream(t, "192.0.2.34")},
		OnRoute: func(string) {
			if exchanges.Add(1) <= 2 {
				entered <- struct{}{}
				<-release
			}
		},
		Observe: func(string, *dns.Msg, time.Time) AnswerRoute {
			observations.Add(1)
			return AnswerRoute{}
		},
	})
	released := false
	defer func() {
		if !released {
			close(release)
		}
	}()
	assertFailure := func(r *dns.Msg) {
		t.Helper()
		assert.Equal(t, dns.RcodeServerFailure, r.Rcode, "expected empty SERVFAIL, got %v", r)
		assert.Empty(t, r.Answer, "expected empty SERVFAIL, got %v", r)
	}
	for _, network := range []string{"udp", "tcp"} {
		assertFailure(query(t, s.Addr(), network, "app.example.test", dns.TypeA))
	}
	require.Zero(t, exchanges.Load(), "closed gate sent upstream exchanges")
	gate.Resume()
	type result struct {
		reply *dns.Msg
		err   error
	}
	results := make(chan result, 2)
	for _, network := range []string{"udp", "tcp"} {
		go func() {
			client := &dns.Client{Net: network, Timeout: 3 * time.Second}
			msg, _, err := client.Exchange(new(dns.Msg).SetQuestion("app.example.test.", dns.TypeA), s.Addr())
			results <- result{msg, err}
		}()
	}
	for range 2 {
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			require.Fail(t, "both live requests did not reach upstream")
		}
	}
	gate.Suspend()
	gate.Resume()
	close(release)
	released = true
	for range 2 {
		r := <-results
		require.NoError(t, r.err)
		assertFailure(r.reply)
	}
	require.Zero(t, observations.Load(), "retired answers observed")
	for _, network := range []string{"udp", "tcp"} {
		r := query(t, s.Addr(), network, "app.example.test", dns.TypeA)
		require.Equal(t, dns.RcodeSuccess, r.Rcode, "new request via %s: %v", network, r)
		require.Len(t, r.Answer, 1, "new request via %s: %v", network, r)
	}
	require.Equal(t, int32(2), observations.Load(), "expected two observations")
}

func TestAdmissionSnapshotsScopedQueryBeforeResolverSelection(t *testing.T) {
	type stampKey struct{}
	var gate Admission
	var current atomic.Int32
	current.Store(1)
	started, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	dialed := make(chan int32, 2)
	upstream := New(Config{
		Upstreams: []model.Upstream{fakeUpstream(t, "192.0.2.34")},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			stamp, _ := ctx.Value(stampKey{}).(int32)
			dialed <- stamp
			return (&net.Dialer{}).DialContext(ctx, network, address)
		},
	})
	t.Cleanup(upstream.CloseIdle)
	var requests atomic.Int32
	s := startServer(t, Config{
		Admission: &gate,
		SnapshotQuery: func(ctx context.Context) context.Context {
			return context.WithValue(ctx, stampKey{}, current.Load())
		},
		Blocked: func(string) bool {
			if requests.Add(1) == 1 {
				close(started)
				<-release
			}
			return false
		},
		SelectResolver: func(string) *Server { return upstream },
	})
	defer unblock()
	gate.Resume()
	late := make(chan int, 1)
	go func() {
		c := dns.Client{Net: "udp", Timeout: 2 * time.Second}
		msg, _, err := c.Exchange(new(dns.Msg).SetQuestion("scope.test.", dns.TypeA), s.Addr())
		if err != nil {
			late <- -1
		} else {
			late <- msg.Rcode
		}
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		require.Fail(t, "request did not reach resolver policy")
	}
	gate.Suspend()
	current.Store(2)
	gate.Resume()
	unblock()
	require.Equal(t, dns.RcodeServerFailure, <-late, "retired response want SERVFAIL")
	got := query(t, s.Addr(), "udp", "scope.test", dns.TypeA)
	require.Equal(t, dns.RcodeSuccess, got.Rcode, "current response: %v", got)
	require.Len(t, dialed, 2, "expected two dial observations")
	old, next := <-dialed, <-dialed
	require.Equal(t, int32(1), old, "dial snapshots")
	require.Equal(t, int32(2), next, "dial snapshots")
}

type stalledReply struct {
	dns.ResponseWriter
	entered chan struct{}
	release chan struct{}
}

func (w stalledReply) RemoteAddr() net.Addr { return &net.TCPAddr{} }

func (w stalledReply) WriteMsg(*dns.Msg) error {
	close(w.entered)
	<-w.release
	return nil
}

func TestAdmissionAllowsUDPWhileTCPWriteStalls(t *testing.T) {
	var gate Admission
	gate.Resume()
	s := startServer(t, Config{Admission: &gate, DropAAAA: true})
	w := stalledReply{entered: make(chan struct{}), release: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.serve(w, new(dns.Msg).SetQuestion("app.example.test.", dns.TypeAAAA), nil)
	}()
	defer func() { close(w.release); <-done }()
	select {
	case <-w.entered:
	case <-time.After(time.Second):
		require.Fail(t, "TCP write did not start")
	}
	r := query(t, s.Addr(), "udp", "app.example.test", dns.TypeAAAA)
	require.Equal(t, dns.RcodeSuccess, r.Rcode, "independent UDP request failed: %v", r)
}

func TestDeadlineClosesPartialDNSStream(t *testing.T) {
	w, peer := net.Pipe()
	defer w.Close()
	defer peer.Close()
	type result struct {
		n   int
		err error
	}
	done := make(chan result, 1)
	go func() {
		n, err := (deadlineConn{w}).Write([]byte{1, 2})
		done <- result{n, err}
	}()
	require.NoError(t, peer.SetReadDeadline(time.Now().Add(2*time.Second)))
	var b [1]byte
	_, err := io.ReadFull(peer, b[:])
	require.NoError(t, err)
	select {
	case r := <-done:
		require.Equal(t, 1, r.n, "expected partial write with timeout, err=%v", r.err)
		require.ErrorIs(t, r.err, os.ErrDeadlineExceeded, "expected partial write with timeout")
	case <-time.After(2 * time.Second):
		require.Fail(t, "partial write remained blocked")
	}
	_, err = peer.Read(b[:])
	require.Equal(t, io.EOF, err, "partial DNS stream not closed")
}

func TestQueuedUDPReplyRechecksGeneration(t *testing.T) {
	var gate Admission
	gate.Resume()
	ready := make(chan struct{})
	s := startServer(t, Config{
		Admission: &gate,
		Upstreams: []model.Upstream{fakeUpstream(t, "192.0.2.34")},
		OnRoute:   func(string) { close(ready) },
	})
	address := s.Addr()
	s.udpWriteMu.Lock()
	locked := true
	defer func() {
		if locked {
			s.udpWriteMu.Unlock()
		}
	}()
	result := make(chan error, 1)
	go func() {
		client := &dns.Client{Net: "udp", Timeout: 3 * time.Second}
		r, _, err := client.Exchange(new(dns.Msg).SetQuestion("app.example.test.", dns.TypeA), address)
		if err == nil && (r.Rcode != dns.RcodeServerFailure || len(r.Answer) != 0) {
			err = errors.New("queued UDP reply did not reject the old generation: " + r.String())
		}
		result <- err
	}()
	select {
	case <-ready:
	case <-time.After(time.Second):
		require.Fail(t, "UDP request did not reach resolver")
	}
	switched := make(chan struct{})
	go func() { gate.Suspend(); gate.Resume(); close(switched) }()
	select {
	case <-switched:
	case <-time.After(time.Second):
		require.Fail(t, "Apply blocked on a queued UDP reply")
	}
	locked = false
	s.udpWriteMu.Unlock()
	require.NoError(t, <-result)
}

type pendingUDPReply struct {
	dns.ResponseWriter
	ready chan struct{}
	calls int
	wrote bool
}

func (w *pendingUDPReply) RemoteAddr() net.Addr {
	w.calls++
	if w.calls == 2 { // The first lookup identifies the client during resolution.
		close(w.ready)
	}
	return &net.UDPAddr{}
}

func (w *pendingUDPReply) WriteMsg(*dns.Msg) error {
	w.wrote = true
	return nil
}

func TestClosingListenerDiscardsQueuedUDPReply(t *testing.T) {
	var logs bytes.Buffer
	s := startServer(t, Config{
		Upstreams: []model.Upstream{fakeUpstream(t, "192.0.2.34")},
		Log:       slog.New(slog.NewTextHandler(&logs, nil)),
		Observe: func(string, *dns.Msg, time.Time) AnswerRoute {
			return AnswerRoute{Check: func() bool { return false }}
		},
	})
	w := &pendingUDPReply{ready: make(chan struct{})}
	q := new(dns.Msg).SetQuestion("app.example.test.", dns.TypeA)
	s.udpWriteMu.Lock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.serve(w, q, s.udp.PacketConn)
	}()
	select {
	case <-w.ready:
	case <-time.After(time.Second):
		s.udpWriteMu.Unlock()
		require.Fail(t, "UDP response did not enter the writer")
	}
	s.CloseIdle()
	s.udpWriteMu.Unlock()
	<-done
	require.False(t, w.wrote, "queued response wrote after shutdown canceled the listener lifetime")
	require.NotContains(t, logs.String(), "DNS answer withheld", "canceled response reported an unavailable route")
}

func TestLANReplyAwaitsRouteWithoutBlockingUDP(t *testing.T) {
	var ready atomic.Bool
	waiting := make(chan struct{})
	s := startServer(t, Config{
		Upstreams: []model.Upstream{fakeUpstream(t, "192.0.2.34")},
		Observe: func(name string, _ *dns.Msg, _ time.Time) AnswerRoute {
			if name != "routed.test." {
				return AnswerRoute{}
			}
			return AnswerRoute{Check: ready.Load, Publish: func() { close(waiting) }}
		},
	})
	type exchange struct {
		msg *dns.Msg
		err error
	}
	done := make(chan exchange, 1)
	go func() {
		c := &dns.Client{Net: "udp", Timeout: time.Second}
		msg, _, err := c.Exchange(new(dns.Msg).SetQuestion("routed.test.", dns.TypeA), s.Addr())
		done <- exchange{msg, err}
	}()
	select {
	case <-waiting:
	case <-time.After(time.Second):
		require.Fail(t, "routed answer never waited for coverage")
	}
	resp := query(t, s.Addr(), "udp", "unmatched.test", dns.TypeA)
	require.Equal(t, dns.RcodeSuccess, resp.Rcode, "unrelated UDP lookup failed while another reply was waiting: %v", resp)
	require.Equal(t, "192.0.2.34", firstA(resp), "unrelated UDP lookup failed while another reply was waiting: %v", resp)
	select {
	case got := <-done:
		require.Failf(t, "routed reply completed early", "routed reply completed before its address was covered: %+v", got)
	default:
	}
	ready.Store(true)
	got := <-done
	require.NoError(t, got.err, "loaded route did not release a positive reply: %+v", got)
	require.Equal(t, dns.RcodeSuccess, got.msg.Rcode, "loaded route did not release a positive reply: %+v", got)
	require.Equal(t, "192.0.2.34", firstA(got.msg), "loaded route did not release a positive reply: %+v", got)
}

func TestLANReplyRechecksCoverageAtWrite(t *testing.T) {
	var checks atomic.Int32
	s := startServer(t, Config{
		Upstreams: []model.Upstream{fakeUpstream(t, "192.0.2.34")},
		Observe: func(string, *dns.Msg, time.Time) AnswerRoute {
			// A later reload replaced the snapshot which covered the answer.
			return AnswerRoute{Check: func() bool { return checks.Add(1) == 1 }}
		},
	})
	resp := query(t, s.Addr(), "udp", "routed.test", dns.TypeA)
	require.Equal(t, dns.RcodeServerFailure, resp.Rcode, "reply escaped after coverage was lost: %v", resp)
	require.Empty(t, resp.Answer, "reply escaped after coverage was lost: %v", resp)
}

func TestLANReplyWithoutActiveRouteReturnsSERVFAIL(t *testing.T) {
	s := startServer(t, Config{
		Upstreams: []model.Upstream{fakeUpstream(t, "192.0.2.34")},
		Observe: func(string, *dns.Msg, time.Time) AnswerRoute {
			return AnswerRoute{Check: func() bool { return false }, Publish: func() {}}
		},
	})
	resp := query(t, s.Addr(), "tcp", "routed.test", dns.TypeA)
	require.Equal(t, dns.RcodeServerFailure, resp.Rcode, "coverage timeout returned a successful answer: %v", resp)
	require.Empty(t, resp.Answer, "coverage timeout returned a successful answer: %v", resp)
}

func TestRouteRejectionWarningIsRateLimited(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs bytes.Buffer
		s := New(Config{Log: slog.New(slog.NewTextHandler(&logs, nil))})
		defer s.CloseIdle()
		s.warnRouteRejection("wait slots full")
		s.warnRouteRejection("timeout")
		got := logs.String()
		require.Equal(t, 1, strings.Count(got, "DNS answer withheld"), "unexpected warnings during burst: %s", got)
		require.Contains(t, got, "wait slots full", "unexpected warnings during burst: %s", got)
		time.Sleep(time.Minute)
		s.warnRouteRejection("timeout")
		got = logs.String()
		require.Equal(t, 2, strings.Count(got, "DNS answer withheld"), "missing warning after cooldown: %s", got)
		require.Contains(t, got, "timeout", "missing warning after cooldown: %s", got)
	})
}

func TestRouteWaitCancellationAndCapacity(t *testing.T) {
	for _, retire := range []bool{false, true} {
		name := "listener close"
		if retire {
			name = "policy retirement"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var gate Admission
				gate.Resume()
				s := New(Config{Observe: func(string, *dns.Msg, time.Time) AnswerRoute { return AnswerRoute{} }})
				defer s.CloseIdle()
				_, generation := gate.begin(t.Context(), nil)
				started := make(chan struct{}, routeWaitSlots)
				done := make(chan string, routeWaitSlots)
				route := AnswerRoute{
					Check:   func() bool { return false },
					Publish: func() { started <- struct{}{} },
				}
				start := time.Now()
				for range routeWaitSlots {
					go func() { done <- s.awaitRoute(route, generation) }()
					<-started
				}
				require.Equal(t, "wait slots full", s.awaitRoute(route, generation), "an extra reply waited with no free route wait slot")
				require.True(t, time.Now().Equal(start), "an extra reply waited with no free route wait slot")
				if retire {
					gate.Suspend()
					gate.Resume()
				} else {
					s.CloseIdle()
				}
				for range routeWaitSlots {
					assert.Equal(t, "canceled", <-done, "canceled wait admitted an uncovered route")
				}
				require.True(t, time.Now().Equal(start), "waiters slept past the cancellation")
			})
		})
	}
}
