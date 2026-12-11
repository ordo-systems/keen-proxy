package dnsfront

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

func withDeterministicQueryIDs(t *testing.T, ids ...uint16) {
	t.Helper()
	prev := nextQueryID
	var mu sync.Mutex
	idx := 0
	nextQueryID = func() (uint16, error) {
		mu.Lock()
		defer mu.Unlock()
		id := ids[idx%len(ids)]
		idx++
		return id, nil
	}
	t.Cleanup(func() {
		nextQueryID = prev
	})
}

func startUDPTCPUpstream(t *testing.T, handle func(network string, req *dns.Msg) *dns.Msg) model.Upstream {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		pc.Close()
		t.Fatal(err)
	}
	serve := func(network string) dns.HandlerFunc {
		return func(w dns.ResponseWriter, r *dns.Msg) {
			if resp := handle(network, r); resp != nil {
				_ = w.WriteMsg(resp)
			}
		}
	}
	udpSrv := &dns.Server{PacketConn: pc, Handler: serve("udp")}
	tcpSrv := &dns.Server{Listener: ln, Handler: serve("tcp")}
	udpReady := make(chan struct{})
	tcpReady := make(chan struct{})
	udpSrv.NotifyStartedFunc = func() { close(udpReady) }
	tcpSrv.NotifyStartedFunc = func() { close(tcpReady) }
	go udpSrv.ActivateAndServe()
	go tcpSrv.ActivateAndServe()
	<-udpReady
	<-tcpReady
	t.Cleanup(func() {
		_ = udpSrv.Shutdown()
		_ = tcpSrv.Shutdown()
	})
	return model.Upstream{Kind: model.UpstreamUDP, Host: "127.0.0.1", Port: uint16(port)}
}

func startDoTUpstream(t *testing.T, handle func(req *dns.Msg) *dns.Msg) (model.Upstream, *x509.CertPool) {
	t.Helper()
	ts := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(ts.Close)

	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	host := ts.Certificate().DNSNames[0]

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: ts.TLS.Certificates,
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	srv := &dns.Server{
		Listener: ln,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			if resp := handle(r); resp != nil {
				_ = w.WriteMsg(resp)
			}
		}),
	}
	ready := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(ready) }
	go srv.ActivateAndServe()
	<-ready
	t.Cleanup(func() { _ = srv.Shutdown() })

	return model.Upstream{Kind: model.UpstreamTLS, Host: host, Port: uint16(port)}, roots
}

func makeAReply(req *dns.Msg, ip string) *dns.Msg {
	resp := new(dns.Msg)
	resp.SetReply(req)
	if len(req.Question) == 1 {
		resp.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
			A:   net.ParseIP(ip),
		}}
	}
	return resp
}

func TestExchangeWireRandomizesIDAndPreservesClientID(t *testing.T) {
	const clientID uint16 = 0x1234

	t.Run("udp", func(t *testing.T) {
		withDeterministicQueryIDs(t, 0xAAAA)
		var seenID atomic.Uint32
		u := startUDPTCPUpstream(t, func(_ string, r *dns.Msg) *dns.Msg {
			seenID.Store(uint32(r.Id))
			return makeAReply(r, "192.0.2.10")
		})
		s := New(Config{Upstreams: []model.Upstream{u}, Timeout: time.Second})
		defer s.CloseIdle()

		req := new(dns.Msg).SetQuestion("udp.example.", dns.TypeA)
		req.Id = clientID
		resp := s.Resolve(context.Background(), req)
		if resp.Rcode != dns.RcodeSuccess {
			t.Fatalf("rcode = %s, want NOERROR", dns.RcodeToString[resp.Rcode])
		}
		if req.Id != clientID {
			t.Fatalf("client req.Id mutated to %#04x, want %#04x", req.Id, clientID)
		}
		if got := uint16(seenID.Load()); got != 0xAAAA {
			t.Fatalf("upstream saw ID %#04x, want 0xaaaa", got)
		}
		if resp.Id != clientID {
			t.Fatalf("resp.Id = %#04x, want client ID %#04x", resp.Id, clientID)
		}
		if got := firstA(resp); got != "192.0.2.10" {
			t.Fatalf("A = %q, want 192.0.2.10", got)
		}
	})

	t.Run("dot", func(t *testing.T) {
		withDeterministicQueryIDs(t, 0xBBBB)
		var seenID atomic.Uint32
		u, roots := startDoTUpstream(t, func(r *dns.Msg) *dns.Msg {
			seenID.Store(uint32(r.Id))
			return makeAReply(r, "192.0.2.11")
		})
		s := New(Config{
			Upstreams:        []model.Upstream{u},
			Bootstrap:        map[string]string{u.Host: "127.0.0.1"},
			RequireBootstrap: true,
			TLSRoots:         roots,
			Timeout:          time.Second,
		})
		defer s.CloseIdle()

		req := new(dns.Msg).SetQuestion("dot.example.", dns.TypeA)
		req.Id = clientID
		resp := s.Resolve(context.Background(), req)
		if resp.Rcode != dns.RcodeSuccess {
			t.Fatalf("rcode = %s, want NOERROR", dns.RcodeToString[resp.Rcode])
		}
		if got := uint16(seenID.Load()); got != 0xBBBB {
			t.Fatalf("DoT upstream saw ID %#04x, want 0xbbbb", got)
		}
		if resp.Id != clientID {
			t.Fatalf("resp.Id = %#04x, want client ID %#04x", resp.Id, clientID)
		}
		if got := firstA(resp); got != "192.0.2.11" {
			t.Fatalf("A = %q, want 192.0.2.11", got)
		}
	})

	t.Run("udp_truncated_tcp_retry", func(t *testing.T) {
		withDeterministicQueryIDs(t, 0xCC01, 0xCC02)
		var udpID, tcpID atomic.Uint32
		u := startUDPTCPUpstream(t, func(network string, r *dns.Msg) *dns.Msg {
			if network == "udp" {
				udpID.Store(uint32(r.Id))
				resp := new(dns.Msg)
				resp.SetReply(r)
				resp.Truncated = true
				return resp
			}
			tcpID.Store(uint32(r.Id))
			return makeAReply(r, "192.0.2.12")
		})
		s := New(Config{Upstreams: []model.Upstream{u}, Timeout: time.Second})
		defer s.CloseIdle()

		req := new(dns.Msg).SetQuestion("tc.example.", dns.TypeA)
		req.Id = clientID
		resp := s.Resolve(context.Background(), req)
		if resp.Rcode != dns.RcodeSuccess {
			t.Fatalf("rcode = %s, want NOERROR", dns.RcodeToString[resp.Rcode])
		}
		if got := uint16(udpID.Load()); got != 0xCC01 {
			t.Fatalf("UDP upstream saw ID %#04x, want 0xcc01", got)
		}
		if got := uint16(tcpID.Load()); got != 0xCC02 {
			t.Fatalf("TCP retry saw ID %#04x, want 0xcc02", got)
		}
		if resp.Id != clientID {
			t.Fatalf("resp.Id = %#04x, want client ID %#04x", resp.Id, clientID)
		}
		if got := firstA(resp); got != "192.0.2.12" {
			t.Fatalf("A = %q, want 192.0.2.12", got)
		}
	})

	t.Run("system_fallback", func(t *testing.T) {
		withDeterministicQueryIDs(t, 0xDDDD)
		var seenID atomic.Uint32
		u := startUDPTCPUpstream(t, func(_ string, r *dns.Msg) *dns.Msg {
			seenID.Store(uint32(r.Id))
			return makeAReply(r, "192.0.2.13")
		})
		s := New(Config{
			Fallback: net.JoinHostPort(u.Host, strconv.Itoa(int(u.Port))),
			Timeout:  time.Second,
		})
		defer s.CloseIdle()

		req := new(dns.Msg).SetQuestion("sys.example.", dns.TypeA)
		req.Id = clientID
		resp := s.Resolve(context.Background(), req)
		if resp.Rcode != dns.RcodeSuccess {
			t.Fatalf("rcode = %s, want NOERROR", dns.RcodeToString[resp.Rcode])
		}
		if got := uint16(seenID.Load()); got != 0xDDDD {
			t.Fatalf("system fallback saw ID %#04x, want 0xdddd", got)
		}
		if resp.Id != clientID {
			t.Fatalf("resp.Id = %#04x, want client ID %#04x", resp.Id, clientID)
		}
		if got := firstA(resp); got != "192.0.2.13" {
			t.Fatalf("A = %q, want 192.0.2.13", got)
		}
	})
}

func TestExchangeWireAcceptsCaseInsensitiveQuestionName(t *testing.T) {
	withDeterministicQueryIDs(t, 0x2222)
	u := startUDPTCPUpstream(t, func(_ string, r *dns.Msg) *dns.Msg {
		resp := makeAReply(r, "192.0.2.20")
		resp.Question[0].Name = "case.example."
		return resp
	})
	var observed atomic.Bool
	s := New(Config{
		Upstreams: []model.Upstream{u},
		Timeout:   time.Second,
		Observe: func(string, *dns.Msg, time.Time) AnswerRoute {
			observed.Store(true)
			return AnswerRoute{}
		},
	})
	defer s.CloseIdle()

	req := new(dns.Msg).SetQuestion("CaSe.ExAmPlE.", dns.TypeA)
	req.Id = 0x5678
	resp := s.Resolve(context.Background(), req)
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode = %s, want NOERROR", dns.RcodeToString[resp.Rcode])
	}
	if resp.Id != 0x5678 {
		t.Fatalf("resp.Id = %#04x, want 0x5678", resp.Id)
	}
	if !observed.Load() {
		t.Fatal("expected valid case-insensitive reply to be observed")
	}
}

func TestExchangeWireRejectsMismatchedResponses(t *testing.T) {
	const clientID uint16 = 0x1111

	corruptors := []struct {
		name    string
		corrupt func(resp *dns.Msg)
	}{
		{
			name: "wrong_id",
			corrupt: func(resp *dns.Msg) {
				resp.Id = clientID
			},
		},
		{
			name: "wrong_name",
			corrupt: func(resp *dns.Msg) {
				resp.Question[0].Name = "evil.example."
			},
		},
		{
			name: "wrong_type",
			corrupt: func(resp *dns.Msg) {
				resp.Question[0].Qtype = dns.TypeAAAA
			},
		},
		{
			name: "wrong_class",
			corrupt: func(resp *dns.Msg) {
				resp.Question[0].Qclass = dns.ClassCHAOS
			},
		},
		{
			name: "empty_question",
			corrupt: func(resp *dns.Msg) {
				resp.Question = nil
			},
		},
		{
			name: "extra_question",
			corrupt: func(resp *dns.Msg) {
				resp.Question = append(resp.Question, dns.Question{
					Name: "extra.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET,
				})
			},
		},
		{
			name: "not_response",
			corrupt: func(resp *dns.Msg) {
				resp.Response = false
			},
		},
	}

	transports := []struct {
		name  string
		setup func(t *testing.T, corrupt func(*dns.Msg)) Config
	}{
		{
			name: "udp",
			setup: func(t *testing.T, corrupt func(*dns.Msg)) Config {
				u := startUDPTCPUpstream(t, func(_ string, r *dns.Msg) *dns.Msg {
					resp := makeAReply(r, "192.0.2.99")
					corrupt(resp)
					return resp
				})
				return Config{Upstreams: []model.Upstream{u}, Timeout: time.Second}
			},
		},
		{
			name: "dot",
			setup: func(t *testing.T, corrupt func(*dns.Msg)) Config {
				u, roots := startDoTUpstream(t, func(r *dns.Msg) *dns.Msg {
					resp := makeAReply(r, "192.0.2.99")
					corrupt(resp)
					return resp
				})
				return Config{
					Upstreams:        []model.Upstream{u},
					Bootstrap:        map[string]string{u.Host: "127.0.0.1"},
					RequireBootstrap: true,
					TLSRoots:         roots,
					Timeout:          time.Second,
				}
			},
		},
		{
			name: "tcp_retry",
			setup: func(t *testing.T, corrupt func(*dns.Msg)) Config {
				u := startUDPTCPUpstream(t, func(network string, r *dns.Msg) *dns.Msg {
					if network == "udp" {
						resp := new(dns.Msg)
						resp.SetReply(r)
						resp.Truncated = true
						return resp
					}
					resp := makeAReply(r, "192.0.2.99")
					corrupt(resp)
					return resp
				})
				return Config{Upstreams: []model.Upstream{u}, Timeout: time.Second}
			},
		},
	}

	for _, tr := range transports {
		for _, tc := range corruptors {
			t.Run(tr.name+"/"+tc.name, func(t *testing.T) {
				withDeterministicQueryIDs(t, 0x3331, 0x3332)
				cfg := tr.setup(t, tc.corrupt)
				var observed atomic.Bool
				cfg.Observe = func(string, *dns.Msg, time.Time) AnswerRoute {
					observed.Store(true)
					return AnswerRoute{}
				}
				s := New(cfg)
				defer s.CloseIdle()

				req := new(dns.Msg).SetQuestion("target.example.", dns.TypeA)
				req.Id = clientID
				resp := s.Resolve(context.Background(), req)
				if resp.Rcode != dns.RcodeServerFailure {
					t.Fatalf("rcode = %s, want SERVFAIL (answer=%v)", dns.RcodeToString[resp.Rcode], resp.Answer)
				}
				if observed.Load() {
					t.Fatal("mismatched response must not be observed for routing")
				}
			})
		}
	}
}

func TestExchangeWireTruncatedUDPMismatchDoesNotRetryTCP(t *testing.T) {
	withDeterministicQueryIDs(t, 0x4441, 0x4442)
	var tcpSeen atomic.Bool
	u := startUDPTCPUpstream(t, func(network string, r *dns.Msg) *dns.Msg {
		if network == "tcp" {
			tcpSeen.Store(true)
			return makeAReply(r, "192.0.2.55")
		}
		resp := new(dns.Msg)
		resp.SetReply(r)
		resp.Truncated = true
		resp.Question[0].Name = "spoofed.example."
		return resp
	})
	var observed atomic.Bool
	s := New(Config{
		Upstreams: []model.Upstream{u},
		Timeout:   time.Second,
		Observe: func(string, *dns.Msg, time.Time) AnswerRoute {
			observed.Store(true)
			return AnswerRoute{}
		},
	})
	defer s.CloseIdle()

	req := new(dns.Msg).SetQuestion("target.example.", dns.TypeA)
	req.Id = 0x9999
	resp := s.Resolve(context.Background(), req)
	if resp.Rcode != dns.RcodeServerFailure {
		t.Fatalf("rcode = %s, want SERVFAIL", dns.RcodeToString[resp.Rcode])
	}
	if tcpSeen.Load() {
		t.Fatal("mismatched truncated UDP reply must not trigger TCP retry")
	}
	if observed.Load() {
		t.Fatal("mismatched truncated UDP reply must not be observed")
	}
}
