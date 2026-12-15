package dnsfront

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"

	"github.com/miekg/dns"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

// udpAdmissionKey carries the listener's generation even when a query selects a different resolver.
type udpAdmissionKey struct{}

type udpAdmission struct {
	gate       *Admission
	generation <-chan struct{}
}

var errUDPFallbackListener = errors.New("UDP fallback matches a DNS listener")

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
