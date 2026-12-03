package dnsfront

import (
	"errors"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/model"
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
		Observe: func(string, *dns.Msg, time.Time) { observations.Add(1) },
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
	wrote bool
}

func (w *pendingUDPReply) RemoteAddr() net.Addr {
	close(w.ready)
	return &net.UDPAddr{}
}

func (w *pendingUDPReply) WriteMsg(*dns.Msg) error {
	w.wrote = true
	return nil
}

func TestClosingListenerDiscardsQueuedUDPReply(t *testing.T) {
	s := startServer(t, Config{})
	w := &pendingUDPReply{ready: make(chan struct{})}
	q := new(dns.Msg).SetQuestion("app.example.test.", dns.TypeA)
	s.udpWriteMu.Lock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.writeReply(w, q, reply(q, dns.RcodeSuccess), time.Time{}, nil, 0, s.udp.PacketConn)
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
}
