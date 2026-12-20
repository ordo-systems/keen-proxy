package dnsfront

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

// udpAdmissionKey carries the listener's generation even when a query selects a different resolver.
type udpAdmissionKey struct{}

type udpAdmission struct {
	gate       *Admission
	generation <-chan struct{}
}

var errUDPFallbackListener = errors.New("UDP fallback matches a DNS listener")

const (
	udpFallbackQueryLimit = 4 * time.Second
	udpFallbackLegBudget  = 1500 * time.Millisecond
)

// hasUDPFallback rejects incomplete configurations without changing legacy resolver behavior.
func (s *Server) hasUDPFallback() bool {
	addr := s.cfg.UDPFallback
	ip := addr.Addr().Unmap()
	if addr.Port() == 0 || ip.Zone() != "" || !(ip.IsGlobalUnicast() || ip.IsLoopback()) ||
		!s.cfg.DirectFallback || s.cfg.DialContext == nil || !strings.HasPrefix(s.cfg.Route, "connection:") || len(s.ups) == 0 {
		return false
	}
	for _, u := range s.ups {
		if u.Kind != model.UpstreamHTTPS && u.Kind != model.UpstreamTLS {
			return false
		}
	}
	return true
}

func (s *Server) udpQueryCanceled(ctx context.Context) bool {
	if ctx.Err() != nil || s.lifetime.Err() != nil {
		return true
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return true
	}
	admission, _ := ctx.Value(udpAdmissionKey{}).(udpAdmission)
	if admission.gate != nil && admission.generation == nil {
		return true
	}
	select {
	case <-admission.generation:
		return true
	default:
		return false
	}
}

// encryptedAttempt snapshots cooldown for ordering only, never for deciding fallback.
type encryptedAttempt struct {
	*upstream
	downUntil time.Time
	cooled    bool
}

func (s *Server) encryptedAttempts(leg int) []encryptedAttempt {
	attempts := make([]encryptedAttempt, 0, len(s.ups))
	var cooled []encryptedAttempt
	now := time.Now()
	for _, u := range s.ups {
		u.mu.Lock()
		until := u.clientDownUntil[leg]
		u.mu.Unlock()
		a := encryptedAttempt{u, until, now.Before(until)}
		if a.cooled {
			cooled = append(cooled, a)
		} else {
			attempts = append(attempts, a)
		}
	}
	return append(attempts, cooled...)
}

func (a encryptedAttempt) record(leg int, success bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if success {
		a.clientDownUntil[leg] = time.Time{}
	} else if !a.cooled && a.clientDownUntil[leg].Equal(a.downUntil) {
		// Neither a cooled attempt nor a concurrent failure extends a cooldown.
		a.clientDownUntil[leg] = time.Now().Add(downDuration)
	}
}

func (s *Server) encryptedAttemptLimit() time.Duration {
	// Extra upstreams share the leg budget without shrinking the normal slot.
	return min(s.cfg.Timeout, udpFallbackLegBudget/time.Duration(min(len(s.ups), 2)))
}

// resolveWithUDPFallback requires an encrypted transport failure from every
// candidate on both paths. A leg budget cannot turn incomplete coverage into
// permission to send plaintext.
func (s *Server) resolveWithUDPFallback(caller context.Context, req *dns.Msg) (*dns.Msg, time.Time) {
	ctx, cancel := context.WithTimeout(caller, udpFallbackQueryLimit)
	defer cancel()
	failure := func() (*dns.Msg, time.Time) {
		return reply(req, dns.RcodeServerFailure), time.Time{}
	}
	success := func(resp *dns.Msg, route string) (*dns.Msg, time.Time) {
		receivedAt := time.Now()
		if report := s.cfg.OnRoute; report != nil {
			report(route)
		}
		return resp, receivedAt
	}
	attemptLimit := s.encryptedAttemptLimit()
	boundLegs := len(s.ups) > 2
	allTransportFailures := true
	for leg, route := range [2]string{s.cfg.Route, "direct-fallback"} {
		legCtx := ctx
		if boundLegs {
			// A spent tunnel budget must not take away the direct path's turn.
			var cancelLeg context.CancelFunc
			legCtx, cancelLeg = context.WithTimeout(ctx, udpFallbackLegBudget)
			defer cancelLeg()
		}
		legDeadline, _ := legCtx.Deadline()
		for _, attempt := range s.encryptedAttempts(leg) {
			if s.udpQueryCanceled(ctx) {
				return failure()
			}
			now := time.Now()
			if boundLegs && !now.Before(legDeadline) {
				allTransportFailures = false
				break
			}
			deadline := now.Add(attemptLimit)
			clipped := boundLegs && legDeadline.Before(deadline)
			attemptCtx, cancel := context.WithDeadline(legCtx, deadline)
			resp, err := s.exchangeTransport(attemptCtx, attempt.Upstream, req, leg == 1, true)
			// Socket deadlines can fire before the context timer reports expiry.
			legExpired := boundLegs && (!time.Now().Before(legDeadline) || legCtx.Err() != nil)
			cancel()
			if err == nil {
				attempt.record(leg, true)
				return success(resp, route)
			}
			if s.udpQueryCanceled(ctx) || errors.Is(err, context.Canceled) {
				return failure()
			}
			// A shortened slot can prove an explicit failure, but not a timeout.
			if legExpired || (clipped && isExchangeTimeout(err)) || isExchangeSetupError(err) {
				allTransportFailures = false
				continue
			}
			attempt.record(leg, false)
		}
	}
	if !allTransportFailures || s.udpQueryCanceled(ctx) {
		return failure()
	}
	resp, err := s.exchangeUDPFallback(ctx, req)
	if err == nil {
		return success(resp, "udp-fallback")
	}
	// Quiet on caller cancellation or policy retirement, not on our own timeout.
	if !s.udpQueryCanceled(caller) && !errors.Is(err, context.Canceled) && s.allowWarning(&s.udpWarnAfter) {
		s.cfg.Log.Warn("UDP DNS fallback failed", "reason", udpFallbackFailureReason(ctx, err))
	}
	return failure()
}

// admittedDatagram fences the outbound write, not the dial, audit, or reply wait.
// The DNS client sets the socket write deadline before invoking Write.
type admittedDatagram struct {
	net.Conn
	admission udpAdmission
	current   func() bool
}

func (c admittedDatagram) Write(p []byte) (int, error) {
	if a := c.admission; a.gate != nil {
		if a.generation == nil || !a.gate.admit(a.generation) {
			return 0, context.Canceled
		}
		defer a.gate.mu.RUnlock()
	}
	if !c.current() {
		return 0, context.Canceled
	}
	return c.Conn.Write(p)
}

// exchangeUDPFallback uses one direct literal UDP socket, without bootstrap or
// TCP retry. The audit hook is outside the network I/O and sees failed attempts.
func (s *Server) exchangeUDPFallback(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	addr := s.cfg.UDPFallback
	if s.matchesUDPListener(addr) {
		return nil, errUDPFallbackListener
	}
	// A DoT dial can fail before the wire client has packed the request.
	// Validate locally before auditing or opening any plaintext socket.
	if wire, err := req.Copy().Pack(); err != nil || len(wire) > dns.MaxMsgSize || req.IsTsig() != nil {
		return nil, exchangeSetupError{errors.New("DNS request cannot be prepared for UDP fallback")}
	}
	ctx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
	defer cancel()
	current := func() bool {
		allow := s.cfg.AllowUDPFallback
		return (allow == nil || allow(ctx)) && !s.udpQueryCanceled(ctx)
	}
	open := func(ctx context.Context, network, _ string) (net.Conn, error) {
		if !current() {
			return nil, context.Canceled
		}
		if audit := s.cfg.OnUDPFallback; audit != nil {
			audit()
		}
		conn, err := (&net.Dialer{}).DialContext(ctx, network, addr.String())
		if err != nil {
			return nil, err
		}
		admission, _ := ctx.Value(udpAdmissionKey{}).(udpAdmission)
		return connectedDatagram{admittedDatagram{conn, admission, current}}, nil
	}
	return s.exchangeWire(ctx, model.Upstream{Kind: model.UpstreamUDP}, req, open, false)
}

// udpFallbackFailureReason exposes only bounded categories to diagnostics.
func udpFallbackFailureReason(ctx context.Context, err error) string {
	switch {
	case errors.Is(err, errUDPFallbackListener):
		return "self-listener"
	case errors.Is(err, errDNSResponseMismatch):
		return "response-mismatch"
	case isExchangeSetupError(err):
		return "local-setup"
	default:
		return fallbackFailureReason(ctx, err)
	}
}

// matchesUDPListener detects exact binds and classifies local delivery only
// once when any listener is wildcard-bound on the destination port.
func (s *Server) matchesUDPListener(target netip.AddrPort) bool {
	configured, _ := netip.ParseAddrPort(s.cfg.Listen)
	other, _ := netip.ParseAddrPort(s.cfg.UDPFallbackOtherListen)
	var bound netip.AddrPort
	if addr := s.boundUDP.Load(); addr != nil {
		bound = *addr
	}
	ip := target.Addr().Unmap()
	wildcard := false
	for _, listen := range [...]netip.AddrPort{configured, other, bound} {
		if !listen.IsValid() || listen.Port() != target.Port() {
			continue
		}
		bind := listen.Addr().Unmap().WithZone("")
		if bind == ip {
			return true
		}
		wildcard = wildcard || bind.IsUnspecified()
	}
	if !wildcard {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	if local := s.cfg.UDPFallbackLocal; local != nil {
		return local(ip)
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return true
	}
	for _, a := range addrs {
		var local net.IP
		switch a := a.(type) {
		case *net.IPNet:
			local = a.IP
		case *net.IPAddr:
			local = a.IP
		}
		if candidate, ok := netip.AddrFromSlice(local); ok && candidate.Unmap() == ip {
			return true
		}
	}
	return false
}
