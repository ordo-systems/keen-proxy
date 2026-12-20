package failover

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
		assert.Equal(t, tc.want, ProbeTimeout(tc.interval), "ProbeTimeout(%d)", tc.interval)
	}
}

func TestProbeDNSErrorAndClassification(t *testing.T) {
	cause := errors.New("servfail")
	dnsErr := &ProbeDNSError{Host: "probe.example", Cause: cause}
	require.Contains(t, dnsErr.Error(), "probe.example")
	require.ErrorIs(t, dnsErr, cause)
	wrapped := fmt.Errorf("lookup: %w", dnsErr)
	require.True(t, IsProbeDNSError(dnsErr), "IsProbeDNSError failed to detect direct ProbeDNSError")
	require.True(t, IsProbeDNSError(wrapped), "IsProbeDNSError failed to detect wrapped ProbeDNSError")
	require.False(t, IsProbeDNSError(nil), "IsProbeDNSError reported nil as DNS error")
	require.False(t, IsProbeDNSError(cause), "IsProbeDNSError reported non-DNS error as DNS error")

	okRes := ClassifyProbeResult(12*time.Millisecond, nil)
	require.False(t, okRes.Unknown, "unexpected ok ProbeResult: %+v", okRes)
	require.NoError(t, okRes.Err, "unexpected ok ProbeResult: %+v", okRes)
	require.Equal(t, 12*time.Millisecond, okRes.Latency, "unexpected ok ProbeResult: %+v", okRes)
	dnsRes := ClassifyProbeResult(0, wrapped)
	require.True(t, dnsRes.Unknown, "unexpected DNS ProbeResult: %+v", dnsRes)
	require.Equal(t, wrapped, dnsRes.Err, "unexpected DNS ProbeResult: %+v", dnsRes)
	dialRes := ClassifyProbeResult(0, cause)
	require.False(t, dialRes.Unknown, "unexpected dial ProbeResult: %+v", dialRes)
	require.Equal(t, cause, dialRes.Err, "unexpected dial ProbeResult: %+v", dialRes)

	assert.Equal(t, RecoveryReached, ClassifyRecoveryEvidence(nil), "nil recovery evidence")
	assert.Equal(t, RecoveryFailed, ClassifyRecoveryEvidence(cause), "dial error recovery evidence")
	assert.Equal(t, RecoveryNone, ClassifyRecoveryEvidence(wrapped), "DNS error recovery evidence")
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

	require.True(t, UsableProtectedProbeReply(q, validReply(), now), "expected valid reply to be usable")
	require.False(t, UsableProtectedProbeReply(q, nil, now), "nil reply must be rejected")
	require.False(t, UsableProtectedProbeReply(q, validReply(), time.Time{}), "zero receipt time must be rejected")

	servfail := validReply()
	servfail.Rcode = dns.RcodeServerFailure
	require.False(t, UsableProtectedProbeReply(q, servfail, now), "SERVFAIL reply must be rejected")

	truncated := validReply()
	truncated.Truncated = true
	require.False(t, UsableProtectedProbeReply(q, truncated, now), "truncated reply must be rejected")

	mismatch := validReply()
	mismatch.Question[0].Name = "other.example."
	require.False(t, UsableProtectedProbeReply(q, mismatch, now), "mismatched question must be rejected")

	caseFold := validReply()
	caseFold.Question[0].Name = "PrObE.ExAmPlE"
	require.True(t, UsableProtectedProbeReply(q, caseFold, now), "canonical case-folded question must be accepted")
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
		require.Equal(t, netip.MustParseAddr("192.0.2.10"), ip)
		require.Equal(t, uint32(30), ttl)
	})

	t.Run("zero ttl preserved", func(t *testing.T) {
		ip, ttl := ProbeAnswerIP(q, []dns.RR{aRecord("probe.example.", "192.0.2.20", 0)})
		require.Equal(t, netip.MustParseAddr("192.0.2.20"), ip)
		require.Equal(t, uint32(0), ttl)
	})

	t.Run("cname loop terminates safely", func(t *testing.T) {
		rrs := []dns.RR{
			cnameRecord("probe.example.", "loop.example.", 60),
			cnameRecord("loop.example.", "probe.example.", 60),
		}
		ip, ttl := ProbeAnswerIP(q, rrs)
		require.False(t, ip.IsValid(), "loop returned valid IP %v", ip)
		require.Equal(t, uint32(0), ttl)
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
		require.NoError(t, err)
		require.Equal(t, netip.MustParseAddr("192.0.2.55"), ip)
		require.Equal(t, receivedAt.Add(45*time.Second), expires)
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
		require.NoError(t, err)
		require.Equal(t, netip.MustParseAddr("192.0.2.56"), ip)
		require.True(t, expires.IsZero(), "expected zero expiry, got %v", expires)
	})

	t.Run("canceled context returns cause", func(t *testing.T) {
		cause := errors.New("canceled lookup")
		ctx, cancel := context.WithCancelCause(t.Context())
		cancel(cause)
		_, _, err := ResolveProtectedProbe(ctx, func(_ context.Context, _ *dns.Msg) (*dns.Msg, time.Time) {
			return nil, time.Time{}
		}, "probe.example.")
		require.ErrorIs(t, err, cause)
	})

	t.Run("no ipv4 records fails", func(t *testing.T) {
		_, _, err := ResolveProtectedProbe(t.Context(), func(_ context.Context, q *dns.Msg) (*dns.Msg, time.Time) {
			r := new(dns.Msg)
			r.SetReply(q)
			return r, receivedAt
		}, "probe.example.")
		require.ErrorContains(t, err, "no IPv4")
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
		require.NoError(t, err, "ProbeHTTP failed")
		require.Equal(t, http.MethodHead, gotMethod)
		require.GreaterOrEqual(t, lat, time.Duration(0))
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
		require.NoError(t, err, "TLS ProbeHTTP failed")
		require.Equal(t, "probe.example", gotSNI)
	})

	t.Run("transport error unwraps query url", func(t *testing.T) {
		c1, c2 := net.Pipe()
		_ = c2.Close()
		_, err := ProbeHTTP(t.Context(), "http://probe.example/path?token=secret-value", "probe.example", func(context.Context) (net.Conn, error) {
			return c1, nil
		})
		require.Error(t, err, "expected error from closed pipe")
		require.NotContains(t, err.Error(), "secret-value", "transport error leaked probe query URL")
	})

	t.Run("dial error returned directly", func(t *testing.T) {
		dialErr := errors.New("outbound unreachable")
		_, err := ProbeHTTP(t.Context(), "http://probe.example/", "probe.example", func(context.Context) (net.Conn, error) {
			return nil, dialErr
		})
		require.ErrorIs(t, err, dialErr)
	})
}
