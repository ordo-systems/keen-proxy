package failover

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestProbeTimeoutBounds(t *testing.T) {
	cases := []struct {
		interval int
		want     time.Duration
	}{
		{0, 3 * time.Second},
		{1, 3 * time.Second},
		{3, 3 * time.Second},
		{7, 7 * time.Second},
		{10, 10 * time.Second},
		{60, 10 * time.Second},
	}
	for _, tc := range cases {
		if got := ProbeTimeout(tc.interval); got != tc.want {
			t.Errorf("ProbeTimeout(%d) = %s, want %s", tc.interval, got, tc.want)
		}
	}
}

func TestProbeDNSErrorAndClassification(t *testing.T) {
	cause := errors.New("servfail")
	dnsErr := &ProbeDNSError{Host: "probe.example", Cause: cause}
	if !strings.Contains(dnsErr.Error(), "probe.example") || !errors.Is(dnsErr, cause) {
		t.Fatalf("unexpected ProbeDNSError: %v", dnsErr)
	}
	wrapped := fmt.Errorf("lookup: %w", dnsErr)
	if !IsProbeDNSError(dnsErr) || !IsProbeDNSError(wrapped) {
		t.Fatal("IsProbeDNSError failed to detect direct or wrapped ProbeDNSError")
	}
	if IsProbeDNSError(nil) || IsProbeDNSError(cause) {
		t.Fatal("IsProbeDNSError reported non-DNS error as DNS error")
	}

	okRes := ClassifyProbeResult(12*time.Millisecond, nil)
	if okRes.Unknown || okRes.Err != nil || okRes.Latency != 12*time.Millisecond {
		t.Fatalf("unexpected ok ProbeResult: %+v", okRes)
	}
	dnsRes := ClassifyProbeResult(0, wrapped)
	if !dnsRes.Unknown || dnsRes.Err != wrapped {
		t.Fatalf("unexpected DNS ProbeResult: %+v", dnsRes)
	}
	dialRes := ClassifyProbeResult(0, cause)
	if dialRes.Unknown || dialRes.Err != cause {
		t.Fatalf("unexpected dial ProbeResult: %+v", dialRes)
	}

	if got := ClassifyRecoveryEvidence(nil); got != RecoveryReached {
		t.Errorf("nil recovery evidence = %v, want RecoveryReached", got)
	}
	if got := ClassifyRecoveryEvidence(cause); got != RecoveryFailed {
		t.Errorf("dial error recovery evidence = %v, want RecoveryFailed", got)
	}
	if got := ClassifyRecoveryEvidence(wrapped); got != RecoveryNone {
		t.Errorf("DNS error recovery evidence = %v, want RecoveryNone", got)
	}
}

func TestUsableProtectedProbeReply(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	q := new(dns.Msg)
	q.SetQuestion("probe.example.", dns.TypeA)

	validReply := func() *dns.Msg {
		r := new(dns.Msg)
		r.SetReply(q)
		return r
	}

	if !UsableProtectedProbeReply(q, validReply(), now) {
		t.Fatal("expected valid reply to be usable")
	}
	if UsableProtectedProbeReply(q, nil, now) {
		t.Fatal("nil reply must be rejected")
	}
	if UsableProtectedProbeReply(q, validReply(), time.Time{}) {
		t.Fatal("zero receipt time must be rejected")
	}

	servfail := validReply()
	servfail.Rcode = dns.RcodeServerFailure
	if UsableProtectedProbeReply(q, servfail, now) {
		t.Fatal("SERVFAIL reply must be rejected")
	}

	truncated := validReply()
	truncated.Truncated = true
	if UsableProtectedProbeReply(q, truncated, now) {
		t.Fatal("truncated reply must be rejected")
	}

	mismatch := validReply()
	mismatch.Question[0].Name = "other.example."
	if UsableProtectedProbeReply(q, mismatch, now) {
		t.Fatal("mismatched question must be rejected")
	}

	caseFold := validReply()
	caseFold.Question[0].Name = "PrObE.ExAmPlE"
	if !UsableProtectedProbeReply(q, caseFold, now) {
		t.Fatal("canonical case-folded question must be accepted")
	}
}

func TestProbeAnswerIP(t *testing.T) {
	q := dns.Question{Name: "probe.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	aRecord := func(name, ip string, ttl uint32) dns.RR {
		return &dns.A{
			Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
			A:   net.ParseIP(ip),
		}
	}
	cnameRecord := func(name, target string, ttl uint32) dns.RR {
		return &dns.CNAME{
			Hdr:    dns.RR_Header{Name: name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: ttl},
			Target: target,
		}
	}

	t.Run("cname chain takes shortest ttl", func(t *testing.T) {
		rrs := []dns.RR{
			aRecord("unrelated.example.", "198.51.100.99", 5),
			cnameRecord("PROBE.example.", "edge.example.", 45),
			aRecord("edge.example.", "192.0.2.10", 120),
			aRecord("edge.example.", "192.0.2.11", 30),
		}
		ip, ttl := ProbeAnswerIP(q, rrs)
		if ip != netip.MustParseAddr("192.0.2.10") || ttl != 30 {
			t.Fatalf("got (%v, %d), want (192.0.2.10, 30)", ip, ttl)
		}
	})

	t.Run("zero ttl preserved", func(t *testing.T) {
		ip, ttl := ProbeAnswerIP(q, []dns.RR{aRecord("probe.example.", "192.0.2.20", 0)})
		if ip != netip.MustParseAddr("192.0.2.20") || ttl != 0 {
			t.Fatalf("got (%v, %d), want (192.0.2.20, 0)", ip, ttl)
		}
	})

	t.Run("cname loop terminates safely", func(t *testing.T) {
		rrs := []dns.RR{
			cnameRecord("probe.example.", "loop.example.", 60),
			cnameRecord("loop.example.", "probe.example.", 60),
		}
		ip, ttl := ProbeAnswerIP(q, rrs)
		if ip.IsValid() || ttl != 0 {
			t.Fatalf("loop returned (%v, %d), want invalid IP and 0 TTL", ip, ttl)
		}
	})
}

func TestResolveProtectedProbe(t *testing.T) {
	receivedAt := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	t.Run("valid answer anchors expiry to receipt time", func(t *testing.T) {
		ip, expires, err := ResolveProtectedProbe(t.Context(), func(_ context.Context, q *dns.Msg) (*dns.Msg, time.Time) {
			r := new(dns.Msg)
			r.SetReply(q)
			r.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 45},
				A:   net.ParseIP("192.0.2.55"),
			}}
			return r, receivedAt
		}, "probe.example.")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ip != netip.MustParseAddr("192.0.2.55") || expires != receivedAt.Add(45*time.Second) {
			t.Fatalf("got (%v, %v), want (192.0.2.55, %v)", ip, expires, receivedAt.Add(45*time.Second))
		}
	})

	t.Run("zero ttl yields zero expiry", func(t *testing.T) {
		ip, expires, err := ResolveProtectedProbe(t.Context(), func(_ context.Context, q *dns.Msg) (*dns.Msg, time.Time) {
			r := new(dns.Msg)
			r.SetReply(q)
			r.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 0},
				A:   net.ParseIP("192.0.2.56"),
			}}
			return r, receivedAt
		}, "probe.example.")
		if err != nil || ip != netip.MustParseAddr("192.0.2.56") || !expires.IsZero() {
			t.Fatalf("got (%v, %v, %v), want valid IP and zero expiry", ip, expires, err)
		}
	})

	t.Run("canceled context returns cause", func(t *testing.T) {
		cause := errors.New("canceled lookup")
		ctx, cancel := context.WithCancelCause(t.Context())
		cancel(cause)
		_, _, err := ResolveProtectedProbe(ctx, func(_ context.Context, _ *dns.Msg) (*dns.Msg, time.Time) {
			return nil, time.Time{}
		}, "probe.example.")
		if !errors.Is(err, cause) {
			t.Fatalf("err = %v, want %v", err, cause)
		}
	})

	t.Run("no ipv4 records fails", func(t *testing.T) {
		_, _, err := ResolveProtectedProbe(t.Context(), func(_ context.Context, q *dns.Msg) (*dns.Msg, time.Time) {
			r := new(dns.Msg)
			r.SetReply(q)
			return r, receivedAt
		}, "probe.example.")
		if err == nil || !strings.Contains(err.Error(), "no IPv4") {
			t.Fatalf("err = %v, want no IPv4 error", err)
		}
	})
}

func TestProbeHTTP(t *testing.T) {
	t.Run("head request and redirect not followed", func(t *testing.T) {
		var gotMethod string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotMethod = r.Method
			w.Header().Set("Location", "http://127.0.0.1:1/never-follow")
			w.WriteHeader(http.StatusFound)
		}))
		defer srv.Close()

		addr := srv.Listener.Addr().String()
		lat, err := ProbeHTTP(t.Context(), srv.URL+"/generate_204", "probe.example", func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", addr)
		})
		if err != nil {
			t.Fatalf("ProbeHTTP failed: %v", err)
		}
		if gotMethod != http.MethodHead || lat < 0 {
			t.Fatalf("method=%q latency=%s", gotMethod, lat)
		}
	})

	t.Run("tls probe skips cert verification and sends sni", func(t *testing.T) {
		var gotSNI string
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS != nil {
				gotSNI = r.TLS.ServerName
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		defer srv.Close()

		addr := srv.Listener.Addr().String()
		_, err := ProbeHTTP(t.Context(), "https://probe.example/generate_204", "probe.example", func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", addr)
		})
		if err != nil {
			t.Fatalf("TLS ProbeHTTP failed: %v", err)
		}
		if gotSNI != "probe.example" {
			t.Fatalf("SNI = %q, want probe.example", gotSNI)
		}
	})

	t.Run("transport error unwraps query url", func(t *testing.T) {
		c1, c2 := net.Pipe()
		_ = c2.Close()
		_, err := ProbeHTTP(t.Context(), "http://probe.example/path?token=secret-value", "probe.example", func(context.Context) (net.Conn, error) {
			return c1, nil
		})
		if err == nil {
			t.Fatal("expected error from closed pipe")
		}
		if strings.Contains(err.Error(), "secret-value") {
			t.Fatalf("transport error leaked probe query URL: %v", err)
		}
	})

	t.Run("dial error returned directly", func(t *testing.T) {
		dialErr := errors.New("outbound unreachable")
		_, err := ProbeHTTP(t.Context(), "http://probe.example/", "probe.example", func(context.Context) (net.Conn, error) {
			return nil, dialErr
		})
		if !errors.Is(err, dialErr) {
			t.Fatalf("err = %v, want %v", err, dialErr)
		}
	})
}
