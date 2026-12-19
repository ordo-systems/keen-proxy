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
		if r.Rcode != dns.RcodeServerFailure || len(r.Answer) != 0 {
			t.Errorf("expected empty SERVFAIL, got %v", r)
		}
	}
	for _, network := range []string{"udp", "tcp"} {
		assertFailure(query(t, s.Addr(), network, "app.example.test", dns.TypeA))
	}
	if got := exchanges.Load(); got != 0 {
		t.Fatalf("closed gate sent %d upstream exchanges", got)
	}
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
			t.Fatal("both live requests did not reach upstream")
		}
	}
	gate.Suspend()
	gate.Resume()
	close(release)
	released = true
	for range 2 {
		r := <-results
		if r.err != nil {
			t.Fatal(r.err)
		}
		assertFailure(r.reply)
	}
	if got := observations.Load(); got != 0 {
		t.Fatalf("retired answers observed: %d", got)
	}
	for _, network := range []string{"udp", "tcp"} {
		r := query(t, s.Addr(), network, "app.example.test", dns.TypeA)
		if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 {
			t.Fatalf("new request via %s: %v", network, r)
		}
	}
	if got := observations.Load(); got != 2 {
		t.Fatalf("expected two observations, got %d", got)
	}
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
		t.Fatal("request did not reach resolver policy")
	}
	gate.Suspend()
	current.Store(2)
	gate.Resume()
	unblock()
	if got := <-late; got != dns.RcodeServerFailure {
		t.Fatalf("retired response = %d, want SERVFAIL", got)
	}
	if got := query(t, s.Addr(), "udp", "scope.test", dns.TypeA); got.Rcode != dns.RcodeSuccess {
		t.Fatalf("current response: %v", got)
	}
	if len(dialed) != 2 {
		t.Fatalf("expected two dial observations, got %d", len(dialed))
	}
	if old, next := <-dialed, <-dialed; old != 1 || next != 2 {
		t.Fatalf("dial snapshots = %d, %d; want 1, 2", old, next)
	}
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
		t.Fatal("TCP write did not start")
	}
	if r := query(t, s.Addr(), "udp", "app.example.test", dns.TypeAAAA); r.Rcode != dns.RcodeSuccess {
		t.Fatalf("independent UDP request failed: %v", r)
	}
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
	if err := peer.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err := io.ReadFull(peer, b[:]); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-done:
		if r.n != 1 || !errors.Is(r.err, os.ErrDeadlineExceeded) {
			t.Fatalf("expected partial write with timeout, got %d bytes: %v", r.n, r.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("partial write remained blocked")
	}
	if _, err := peer.Read(b[:]); err != io.EOF {
		t.Fatalf("partial DNS stream not closed: %v", err)
	}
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
		t.Fatal("UDP request did not reach resolver")
	}
	switched := make(chan struct{})
	go func() { gate.Suspend(); gate.Resume(); close(switched) }()
	select {
	case <-switched:
	case <-time.After(time.Second):
		t.Fatal("Apply blocked on a queued UDP reply")
	}
	locked = false
	s.udpWriteMu.Unlock()
	if err := <-result; err != nil {
		t.Fatal(err)
	}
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
		t.Fatal("UDP response did not enter the writer")
	}
	s.CloseIdle()
	s.udpWriteMu.Unlock()
	<-done
	if w.wrote {
		t.Fatal("queued response wrote after shutdown canceled the listener lifetime")
	}
	if strings.Contains(logs.String(), "DNS answer withheld") {
		t.Fatal("canceled response reported an unavailable route")
	}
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
		t.Fatal("routed answer never waited for coverage")
	}
	if resp := query(t, s.Addr(), "udp", "unmatched.test", dns.TypeA); resp.Rcode != dns.RcodeSuccess || firstA(resp) != "192.0.2.34" {
		t.Fatalf("unrelated UDP lookup failed while another reply was waiting: %v", resp)
	}
	select {
	case got := <-done:
		t.Fatalf("routed reply completed before its address was covered: %+v", got)
	default:
	}
	ready.Store(true)
	got := <-done
	if got.err != nil || got.msg.Rcode != dns.RcodeSuccess || firstA(got.msg) != "192.0.2.34" {
		t.Fatalf("loaded route did not release a positive reply: %+v", got)
	}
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
	if resp := query(t, s.Addr(), "udp", "routed.test", dns.TypeA); resp.Rcode != dns.RcodeServerFailure || len(resp.Answer) != 0 {
		t.Fatalf("reply escaped after coverage was lost: %v", resp)
	}
}

func TestLANReplyWithoutActiveRouteReturnsSERVFAIL(t *testing.T) {
	s := startServer(t, Config{
		Upstreams: []model.Upstream{fakeUpstream(t, "192.0.2.34")},
		Observe: func(string, *dns.Msg, time.Time) AnswerRoute {
			return AnswerRoute{Check: func() bool { return false }, Publish: func() {}}
		},
	})
	if resp := query(t, s.Addr(), "tcp", "routed.test", dns.TypeA); resp.Rcode != dns.RcodeServerFailure || len(resp.Answer) != 0 {
		t.Fatalf("coverage timeout returned a successful answer: %v", resp)
	}
}

func TestRouteRejectionWarningIsRateLimited(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs bytes.Buffer
		s := New(Config{Log: slog.New(slog.NewTextHandler(&logs, nil))})
		defer s.CloseIdle()
		s.warnRouteRejection("wait slots full")
		s.warnRouteRejection("timeout")
		if got := logs.String(); strings.Count(got, "DNS answer withheld") != 1 || !strings.Contains(got, "wait slots full") {
			t.Fatalf("unexpected warnings during burst: %s", got)
		}
		time.Sleep(time.Minute)
		s.warnRouteRejection("timeout")
		if got := logs.String(); strings.Count(got, "DNS answer withheld") != 2 || !strings.Contains(got, "timeout") {
			t.Fatalf("missing warning after cooldown: %s", got)
		}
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
				if got := s.awaitRoute(route, generation); got != "wait slots full" || !time.Now().Equal(start) {
					t.Fatal("an extra reply waited with no free route wait slot")
				}
				if retire {
					gate.Suspend()
					gate.Resume()
				} else {
					s.CloseIdle()
				}
				for range routeWaitSlots {
					if <-done != "canceled" {
						t.Error("canceled wait admitted an uncovered route")
					}
				}
				if !time.Now().Equal(start) {
					t.Fatal("waiters slept past the cancellation")
				}
			})
		})
	}
}
