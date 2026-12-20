package dnsfront

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/miekg/dns"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

// nextQueryID returns a cryptographically random DNS transaction ID.
// Tests may override it to make upstream IDs deterministic.
var nextQueryID = randomQueryID

var errDNSResponseMismatch = errors.New("DNS response mismatch")

// exchangeSetupError marks a local preparation failure, not a failed encrypted exchange.
type exchangeSetupError struct{ error }

func (e exchangeSetupError) Unwrap() error { return e.error }

func isExchangeSetupError(err error) bool {
	var setup exchangeSetupError
	return errors.As(err, &setup)
}

func randomQueryID() (uint16, error) {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(b[:]), nil
}

// clientKey carries the actual DNS socket peer, not data supplied by the requester.
type clientKey struct{}

// connectedDatagram preserves datagram framing when a tunnel dialer returns
// a connected UDP transport wrapped as net.Conn.
type connectedDatagram struct{ net.Conn }

func (c connectedDatagram) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := c.Read(p)
	return n, c.RemoteAddr(), err
}

func (c connectedDatagram) WriteTo(p []byte, addr net.Addr) (int, error) {
	remote := c.RemoteAddr()
	if addr == nil || remote == nil || addr.Network() != remote.Network() || addr.String() != remote.String() {
		return 0, fmt.Errorf("cannot change the peer of a connected DNS datagram")
	}
	return c.Write(p)
}

// dialFunc dials an upstream socket; the address argument is ignored by upstreamDialer.
type dialFunc = func(ctx context.Context, network, address string) (net.Conn, error)

type dohClientKey struct {
	upstream            model.Upstream
	direct, udpFallback bool
}

type dohAttemptKey struct{}

// dohAttempt bridges the request deadline to net/http's detached dial context.
// The request may finish before a dial starts, so absence of a fresh attempt
// cannot be counted as an encrypted failure.
type dohAttempt struct {
	deadline time.Time
	started  atomic.Bool
}

// exchangeTransport uses configured or explicit direct dialing with bootstrap IPs and TLS identity.
// It bounds response reads and retries truncated UDP answers over TCP.
func (s *Server) exchangeTransport(ctx context.Context, u model.Upstream, req *dns.Msg, direct, udpFallback bool) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
	defer cancel()
	if udpFallback && ctx.Err() != nil {
		return nil, exchangeSetupError{ctx.Err()}
	}
	host, open, err := s.upstreamDialer(u, direct)
	if err != nil {
		return nil, exchangeSetupError{err}
	}
	if udpFallback && (u.Host == "" || u.Port == 0) {
		return nil, exchangeSetupError{errors.New("invalid encrypted DNS endpoint")}
	}
	if udpFallback && s.cfg.Bootstrap[u.Host] != "" {
		if _, err := netip.ParseAddr(host); err != nil {
			return nil, exchangeSetupError{errors.New("invalid DNS bootstrap address")}
		}
	}
	if u.Kind == model.UpstreamHTTPS {
		return s.exchangeDoH(ctx, u, host, req, direct, open, udpFallback)
	}
	if udpFallback {
		dial := open
		open = func(ctx context.Context, network, address string) (net.Conn, error) {
			if err := ctx.Err(); err != nil {
				return nil, exchangeSetupError{err}
			}
			return dial(ctx, network, address)
		}
	}
	return s.exchangeWire(ctx, u, req, open, true)
}

// exchangeSystem queries the legacy system resolver. That resolver is UDP-only
// by construction, so it never reaches the DoH client and cannot select a request URL.
func (s *Server) exchangeSystem(ctx context.Context, u model.Upstream, req *dns.Msg) (*dns.Msg, error) {
	if u.Kind != model.UpstreamUDP {
		return nil, errors.New("system resolver must use plain UDP DNS")
	}
	ctx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
	defer cancel()
	_, open, err := s.upstreamDialer(u, false)
	if err != nil {
		return nil, err
	}
	return s.exchangeWire(ctx, u, req, open, true)
}

// upstreamDialer returns the socket host after bootstrap pinning and a dialer
// bound to it, using the tunnel dialer unless direct dialing is requested.
func (s *Server) upstreamDialer(u model.Upstream, direct bool) (string, dialFunc, error) {
	host := u.Host
	if ip := s.cfg.Bootstrap[host]; ip != "" {
		host = ip
	} else if s.cfg.RequireBootstrap {
		if _, err := netip.ParseAddr(host); err != nil {
			return "", nil, fmt.Errorf("no bootstrap IP for %s", host)
		}
	}
	address := net.JoinHostPort(host, strconv.Itoa(int(u.Port)))
	dial := s.cfg.DialContext
	if direct || dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	return host, func(ctx context.Context, network, _ string) (net.Conn, error) { return dial(ctx, network, address) }, nil
}

// exchangeDoH posts one DNS message to a DoH upstream. host is the pinned socket
// address, which client IP forwarding requires to be a unicast literal.
func (s *Server) exchangeDoH(ctx context.Context, u model.Upstream, host string, req *dns.Msg, direct bool, open dialFunc, udpFallback bool) (*dns.Msg, error) {
	q := req.Copy()
	q.Id = 0
	wire, err := q.Pack()
	if err != nil {
		return nil, exchangeSetupError{err}
	}
	key := dohClientKey{u, direct, udpFallback}
	s.clientsMu.Lock()
	client := s.clients[key]
	if client == nil {
		tr := &http.Transport{DialContext: open, ForceAttemptHTTP2: true, MaxIdleConns: 4, MaxIdleConnsPerHost: 2, IdleConnTimeout: 30 * time.Second, TLSClientConfig: &tls.Config{ServerName: u.Host, MinVersion: tls.VersionTLS12, RootCAs: s.cfg.TLSRoots}}
		if udpFallback {
			// net/http keeps connection setup alive independently of a request.
			// Restore each dial's own deadline and also cap the detached handshake.
			tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				a, _ := ctx.Value(dohAttemptKey{}).(*dohAttempt)
				if a == nil {
					return nil, exchangeSetupError{errors.New("missing DoH attempt deadline")}
				}
				ctx, cancel := context.WithDeadline(ctx, a.deadline)
				defer cancel()
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				a.started.Store(true)
				return open(ctx, network, address)
			}
			tr.TLSHandshakeTimeout = s.encryptedAttemptLimit()
		}
		client = &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		s.clients[key] = client
	}
	s.clientsMu.Unlock()

	endpoint := "https://" + u.Addr() + u.Path
	var attempt *dohAttempt
	if udpFallback {
		if !strings.HasPrefix(u.Path, "/") {
			return nil, exchangeSetupError{errors.New("invalid DoH request URL")}
		}
		// The model stores a decoded path. Encode it as path data, not URL
		// syntax that could reinterpret literal percent, question or hash signs.
		endpoint = (&url.URL{Scheme: "https", Host: u.Addr(), Path: u.Path}).String()
		deadline, _ := ctx.Deadline()
		attempt = &dohAttempt{deadline: deadline}
		ctx = httptrace.WithClientTrace(context.WithValue(ctx, dohAttemptKey{}, attempt), &httptrace.ClientTrace{
			GotConn: func(httptrace.GotConnInfo) {
				if time.Now().Before(attempt.deadline) {
					attempt.started.Store(true)
				}
			},
		})
	}
	headers := http.Header{
		"Content-Type": {"application/dns-message"},
		"Accept":       {"application/dns-message"},
	}
	buildReq := func(reqCtx context.Context) (*http.Request, error) {
		r, err := http.NewRequestWithContext(reqCtx, "POST", endpoint, bytes.NewReader(wire))
		if err != nil || udpFallback && r.URL.Host != u.Addr() {
			return nil, exchangeSetupError{errors.New("invalid DoH request URL")}
		}
		r.Header = headers.Clone()
		return r, nil
	}
	var reused, gotResponse atomic.Bool
	firstCtx := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GetConn: func(string) {
			reused.Store(false)
		},
		GotConn: func(info httptrace.GotConnInfo) {
			reused.Store(info.Reused)
		},
		GotFirstResponseByte: func() {
			gotResponse.Store(true)
		},
	})
	r, err := buildReq(firstCtx)
	if err != nil {
		return nil, err
	}
	if target := s.cfg.ClientIPUpstream; target != nil && *target == u {
		// Identity must not travel over a tunnel or an implicit fallback path.
		addr, err := netip.ParseAddr(host)
		ip := addr.Unmap()
		if err != nil || addr.Zone() != "" || !(ip.IsLoopback() || ip.IsGlobalUnicast()) || s.cfg.Route != "direct" || direct || s.cfg.DialContext != nil {
			return nil, exchangeSetupError{errors.New("DNS client IP forwarding requires direct DoH with a unicast destination")}
		}
		if peer, _ := ctx.Value(clientKey{}).(string); peer != "" {
			if addr, err := netip.ParseAddrPort(peer); err == nil {
				realIP := addr.Addr().Unmap().WithZone("").String()
				headers.Set("X-Real-IP", realIP)
				r.Header.Set("X-Real-IP", realIP)
			}
		}
	}
	res, err := client.Do(r)
	if err != nil {
		// The wrapper includes the URL, whose path may identify a private profile.
		if cause := errors.Unwrap(err); cause != nil {
			err = cause
		}
		// DoH POST queries are semantically idempotent (RFC 8484). Retry once
		// within the same context budget when a reused pooled connection died
		// before any response arrived (for example, an HTTP/2 socket closed by
		// selector switch before http2's readLoop evicted it). Go's HTTP/2
		// transport marks the failed ClientConn closed before RoundTrip returns,
		// so the retry dials a fresh connection.
		if s.lifetime.Err() == nil && (attempt == nil || !s.udpQueryCanceled(ctx)) &&
			canRetryReusedDoH(ctx, err, reused.Load(), gotResponse.Load()) {
			firstErr := err
			retryReq, reqErr := buildReq(ctx)
			if reqErr != nil {
				return nil, reqErr
			}
			res, err = client.Do(retryReq)
			if err != nil {
				if cause := errors.Unwrap(err); cause != nil {
					err = cause
				}
				err = fmt.Errorf("DoH retry after stale pooled connection (%v) failed: %w", firstErr, err) //nolint:errorlint // intentionally wrap only the retry failure, not the stale-connection trigger
			}
		}
	}
	if err != nil {
		if attempt != nil && !attempt.started.Load() {
			return nil, exchangeSetupError{err}
		}
		return nil, err
	}
	defer res.Body.Close()
	// Any 2xx may carry a valid DNS response (RFC 8484); legacy callers
	// retain their 200-only policy.
	if status := res.StatusCode; status != http.StatusOK && (!udpFallback || status < 200 || status >= 300) {
		return nil, fmt.Errorf("DoH HTTP %d", status)
	}
	ct := res.Header.Get("Content-Type")
	if udpFallback {
		ct, _, err = mime.ParseMediaType(ct)
		if err != nil {
			return nil, errors.New("invalid DoH content type")
		}
	}
	if ct != "application/dns-message" {
		return nil, fmt.Errorf("DoH content type %q", ct)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, 65536))
	if err != nil {
		return nil, err
	}
	if len(raw) > 65535 {
		return nil, fmt.Errorf("DoH response too large")
	}
	resp := new(dns.Msg)
	if err := resp.Unpack(raw); err != nil {
		return nil, err
	}
	if !validResponse(q, resp) {
		return nil, fmt.Errorf("DoH question mismatch")
	}
	return resp, nil
}

// exchangeWire sends DNS over UDP or TLS. Legacy callers retry truncated UDP answers over TCP.
// Each wire exchange uses a copied message with an independent random ID and
// validates that the reply matches both that ID and the single question before
// restoring the client's original ID.
func (s *Server) exchangeWire(ctx context.Context, u model.Upstream, req *dns.Msg, open dialFunc, retryTCP bool) (*dns.Msg, error) {
	exchange := func(network string) (*dns.Msg, error) {
		id, err := nextQueryID()
		if err != nil {
			return nil, exchangeSetupError{err}
		}
		q := req.Copy()
		q.Id = id
		conn, err := open(ctx, network, "")
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		rawConn := conn
		stop := context.AfterFunc(ctx, func() { rawConn.Close() })
		defer stop()
		if u.Kind == model.UpstreamTLS {
			tc := tls.Client(conn, &tls.Config{ServerName: u.Host, MinVersion: tls.VersionTLS12, RootCAs: s.cfg.TLSRoots})
			if err := tc.HandshakeContext(ctx); err != nil {
				return nil, err
			}
			conn = tc
		}
		if network == "udp" {
			// miekg/dns checks the interface to distinguish UDP from the
			// two-byte TCP length prefix; the dialer's network is authoritative.
			if _, ok := conn.(net.PacketConn); !ok {
				conn = connectedDatagram{conn}
			}
		}
		c := &dns.Client{Net: network, UDPSize: dns.DefaultMsgSize}
		resp, _, err := c.ExchangeWithConnContext(ctx, q, &dns.Conn{Conn: conn, UDPSize: dns.DefaultMsgSize})
		if err != nil {
			return nil, err
		}
		if !validResponse(q, resp) {
			return nil, errDNSResponseMismatch
		}
		resp.Id = req.Id
		return resp, nil
	}
	if u.Kind == model.UpstreamTLS {
		return exchange("tcp")
	}
	resp, err := exchange("udp")
	if retryTCP && err == nil && resp.Truncated {
		return exchange("tcp")
	}
	return resp, err
}

// canRetryReusedDoH reports whether a failed DoH POST on a reused pooled
// connection may be retried once on a fresh connection within the same budget.
// It allows closed/reset socket I/O errors and HTTP/2 connection-close/GOAWAY
// failures before any response arrives, while excluding fresh connections,
// started responses (including redirect errors), expired or canceled contexts,
// TLS remote alerts, and HTTP/2 stream rejections.
func canRetryReusedDoH(ctx context.Context, err error, reused, gotResponse bool) bool {
	if !reused || gotResponse || ctx.Err() != nil {
		return false
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return false
	}
	if errors.Is(err, context.Canceled) || isExchangeTimeout(err) || isExchangeSetupError(err) {
		return false
	}
	return isClosedReusedDoHError(err)
}

func isClosedReusedDoHError(err error) bool {
	if errors.Is(err, net.ErrClosed) ||
		errors.Is(err, os.ErrClosed) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, io.ErrClosedPipe) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, syscall.ENOTCONN) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && (opErr.Op == "read" || opErr.Op == "write") && !opErr.Timeout() {
		return true
	}
	msg := err.Error()
	if strings.HasPrefix(msg, "http2: server sent GOAWAY and closed the connection;") {
		if beforeDebug, _, ok := strings.Cut(msg, ", debug="); ok && strings.HasSuffix(beforeDebug, ", ErrCode=NO_ERROR") {
			return true
		}
	}
	switch msg {
	case "http2: client connection force closed via ClientConn.Close",
		"http2: client connection lost",
		"http2: client conn is closed",
		"http: server closed idle connection",
		"tls: protocol is shutdown":
		return true
	}
	return false
}

// validResponse binds a DNS response to the requested ID and single question.
func validResponse(q, r *dns.Msg) bool {
	if q == nil || r == nil || !r.Response || r.Id != q.Id || len(r.Question) != 1 || len(q.Question) != 1 {
		return false
	}
	rq, qq := r.Question[0], q.Question[0]
	return rq.Qtype == qq.Qtype && rq.Qclass == qq.Qclass &&
		dns.CanonicalName(rq.Name) == dns.CanonicalName(qq.Name)
}
