package dnsfront

import (
	"context"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestDoHClientIPUsesSocketPeerOnly(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.RequestURI == "/redirect" {
			http.Redirect(w, r, "/local/dns-query", http.StatusTemporaryRedirect)
			return
		}
		if r.RequestURI != "/local/dns-query" {
			http.NotFound(w, r)
			return
		}
		b, err := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if err != nil || q.Unpack(b) != nil || len(q.Question) != 1 {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		// Simulate different filtering for the same query when the socket peer is known.
		ip := net.IPv4(192, 0, 2, 1)
		switch r.Header.Get("X-Real-IP") {
		case "127.0.0.1":
			ip = net.IPv4zero
		case "":
		default:
			http.Error(w, "unexpected client IP", http.StatusBadRequest)
			return
		}
		m := new(dns.Msg).SetReply(q)
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: ip}}
		wire, _ := m.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(wire)
	}))
	defer srv.Close()
	upstream, err := model.ParseUpstream(srv.URL + "/local/dns-query")
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	for _, enabled := range []bool{false, true} {
		cfg := Config{Upstreams: []model.Upstream{upstream}, TLSRoots: roots, Route: "direct"}
		if enabled {
			cfg.ClientIPUpstream = &upstream
		}
		s := startServer(t, cfg)
		q := new(dns.Msg).SetQuestion("example.test.", dns.TypeA)
		q.SetEdns0(1232, false)
		q.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 32, Address: net.IPv4(127, 0, 0, 2).To4()}}
		for _, network := range []string{"udp", "tcp"} {
			client := &dns.Client{Net: network, Timeout: time.Second}
			r, _, err := client.Exchange(q, s.Addr())
			require.NoError(t, err)
			want := "192.0.2.1"
			if enabled {
				want = "0.0.0.0"
			}
			assert.Equal(t, want, firstA(r), "forwarding=%v transport=%s", enabled, network)
		}
		peer := netip.MustParseAddrPort("127.0.0.1:12345")
		real, err := s.ResolveFakeIP(t.Context(), q, peer, func(addr netip.Addr) bool { return addr.IsGlobalUnicast() })
		if enabled {
			require.Error(t, err, "recovery ignored per-device filtering: %v", real)
		} else {
			require.NoError(t, err, "recovery sent identity without opt-in: %v", real)
			require.Equal(t, "192.0.2.1", firstA(real), "recovery sent identity without opt-in: %v", real)
		}
		r, _ := s.ResolveRaw(context.Background(), q)
		assert.Equal(t, "192.0.2.1", firstA(r), "internal query leaked peer identity")
	}

	// Even a redirect on the same origin cannot send identity to another handler.
	redirect, err := model.ParseUpstream(srv.URL + "/redirect")
	require.NoError(t, err)
	s := startServer(t, Config{Upstreams: []model.Upstream{redirect}, TLSRoots: roots, Route: "direct", ClientIPUpstream: &redirect})
	got := query(t, s.Addr(), "udp", "example.test", dns.TypeA).Rcode
	assert.Equal(t, dns.RcodeServerFailure, got, "redirect returned %s, want SERVFAIL", dns.RcodeToString[got])
}
