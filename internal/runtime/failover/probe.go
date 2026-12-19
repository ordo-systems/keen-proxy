package failover

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// RecoveryEvidence records whether a stale-address recovery probe proved
// reachability through a configured VPN backup.
type RecoveryEvidence uint8

const (
	RecoveryNone RecoveryEvidence = iota
	RecoveryFailed
	RecoveryReached
)

// ProbeResult carries one HTTP probe outcome back to serialized health updates.
type ProbeResult struct {
	Latency  time.Duration
	Err      error
	Unknown  bool
	Recovery RecoveryEvidence
}

// ProbeDNSError marks an inconclusive probe cycle caused by DNS resolution
// failure rather than an outbound connectivity failure.
type ProbeDNSError struct {
	Host  string
	Cause error
}

func (e *ProbeDNSError) Error() string {
	return fmt.Sprintf("probe address %s did not resolve: %v", e.Host, e.Cause)
}

func (e *ProbeDNSError) Unwrap() error { return e.Cause }

// IsProbeDNSError reports whether err represents an inconclusive probe DNS
// resolution failure rather than an outbound reachability failure.
func IsProbeDNSError(err error) bool {
	var dnsErr *ProbeDNSError
	return errors.As(err, &dnsErr)
}

// ProbeTimeout bounds per-cycle DNS and HTTP probe deadlines from the
// configured failover interval in seconds.
func ProbeTimeout(intervalSec int) time.Duration {
	return min(10*time.Second, max(3*time.Second, time.Duration(intervalSec)*time.Second))
}

// ClassifyProbeResult turns a single outbound probe outcome into a ProbeResult.
func ClassifyProbeResult(latency time.Duration, err error) ProbeResult {
	return ProbeResult{
		Latency: latency,
		Err:     err,
		Unknown: IsProbeDNSError(err),
	}
}

// ClassifyRecoveryEvidence classifies an outbound probe run during DNS
// recovery without overturning the cycle's unknown DNS failure state.
func ClassifyRecoveryEvidence(err error) RecoveryEvidence {
	if err == nil {
		return RecoveryReached
	}
	if !IsProbeDNSError(err) {
		return RecoveryFailed
	}
	return RecoveryNone
}

// SameDNSQuestion reports whether two DNS questions ask for the same record.
func SameDNSQuestion(a, b dns.Question) bool {
	return a.Qtype == b.Qtype && a.Qclass == b.Qclass &&
		strings.EqualFold(dns.CanonicalName(a.Name), dns.CanonicalName(b.Name))
}

// UsableProtectedProbeReply admits only a matching, complete upstream reply
// with a receipt time that can anchor its lifetime.
func UsableProtectedProbeReply(q, r *dns.Msg, receivedAt time.Time) bool {
	return r != nil &&
		!receivedAt.IsZero() &&
		r.Rcode == dns.RcodeSuccess &&
		!r.Truncated &&
		len(r.Question) == 1 &&
		SameDNSQuestion(r.Question[0], q.Question[0])
}

// ProbeAnswerIP follows only the question's CNAME chain, taking the shortest
// lifetime from its aliases and A records (including transaction-only TTL zero).
func ProbeAnswerIP(q dns.Question, answer []dns.RR) (netip.Addr, uint32) {
	name, ttl := q.Name, ^uint32(0)
	for range min(len(answer)+1, 16) {
		var ip netip.Addr
		var alias string
		for _, rr := range answer {
			h := rr.Header()
			if h.Class != q.Qclass || !strings.EqualFold(name, h.Name) {
				continue
			}
			switch rr := rr.(type) {
			case *dns.CNAME:
				alias = rr.Target
				ttl = min(ttl, h.Ttl)
			case *dns.A:
				if v4 := rr.A.To4(); v4 != nil {
					if !ip.IsValid() {
						ip = netip.AddrFrom4([4]byte(v4))
					}
					ttl = min(ttl, h.Ttl)
				}
			}
		}
		if alias == "" {
			return ip, ttl
		}
		name = alias
	}
	return netip.Addr{}, 0
}

// ResolveProtectedProbe resolves name via the provided protected DNS callback
// and keeps the upstream receipt time, not the end of DNS processing, as the
// origin of the answer lifetime.
func ResolveProtectedProbe(ctx context.Context, resolve func(context.Context, *dns.Msg) (*dns.Msg, time.Time), name string) (netip.Addr, time.Time, error) {
	q := new(dns.Msg)
	q.SetQuestion(name, dns.TypeA)
	r, receivedAt := resolve(ctx, q)
	if err := context.Cause(ctx); err != nil {
		return netip.Addr{}, time.Time{}, err
	}
	if !UsableProtectedProbeReply(q, r, receivedAt) {
		rcode := "no reply"
		if r != nil {
			rcode = dns.RcodeToString[r.Rcode]
		}
		return netip.Addr{}, time.Time{}, fmt.Errorf("protected DNS returned %s", rcode)
	}
	ip, ttl := ProbeAnswerIP(q.Question[0], r.Answer)
	if !ip.IsValid() {
		return netip.Addr{}, time.Time{}, errors.New("protected DNS returned no IPv4 addresses")
	}
	var expires time.Time
	if ttl > 0 {
		expires = receivedAt.Add(time.Duration(ttl) * time.Second)
	}
	return ip, expires, nil
}

// ProbeHTTP dials a connection via dial and sends one HTTP HEAD request to
// rawURL using host as TLS SNI. Any HTTP response proves reachability,
// regardless of status code or redirects.
func ProbeHTTP(ctx context.Context, rawURL, host string, dial func(context.Context) (net.Conn, error)) (time.Duration, error) {
	start := time.Now()
	conn, err := dial(ctx)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	client := http.Client{
		Transport: &http.Transport{
			DialContext:       func(context.Context, string, string) (net.Conn, error) { return conn, nil },
			DisableKeepAlives: true,
			// Probe reachability only: root certificates may be absent,
			// and the request carries no secrets.
			TLSClientConfig: &tls.Config{ServerName: host, InsecureSkipVerify: true},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, rawURL, nil)
	if err != nil {
		return 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		// net/http wraps transport errors with the full probe URL, including its query.
		if cause := errors.Unwrap(err); cause != nil {
			err = cause
		}
		return 0, err
	}
	resp.Body.Close()
	return time.Since(start), nil
}
