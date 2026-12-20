// Package publicip classifies addresses for egress driven by remote feeds.
package publicip

import (
	"context"
	"errors"
	"net/netip"
	"syscall"
)

// ErrEgressNotAllowed is returned when a numeric destination fails kernel
// egress admission or socket device binding. It is intentionally redacted.
var ErrEgressNotAllowed = errors.New("destination egress is not allowed")

// EgressError wraps ErrEgressNotAllowed with non-sensitive diagnostic metadata
// identifying which admission or socket-binding step rejected the destination.
// Its Error text stays redacted so callers that log or surface err.Error() do
// not expose internal routing details.
type EgressError struct {
	Stage     string
	Family    string
	Device    string
	RouteType int
	Routes    int
	Cause     error
}

// Error returns the redacted ErrEgressNotAllowed message.
func (e *EgressError) Error() string {
	return ErrEgressNotAllowed.Error()
}

// Unwrap lets errors.Is match ErrEgressNotAllowed.
func (e *EgressError) Unwrap() error {
	return ErrEgressNotAllowed
}

// LogAttrs returns safe slog key/value pairs describing the rejection stage.
func (e *EgressError) LogAttrs() []any {
	if e == nil {
		return nil
	}
	attrs := make([]any, 0, 12)
	if e.Stage != "" {
		attrs = append(attrs, "stage", e.Stage)
	}
	if e.Family != "" {
		attrs = append(attrs, "family", e.Family)
	}
	if e.Device != "" {
		attrs = append(attrs, "device", e.Device)
	}
	if e.Stage == "route_type" || e.Stage == "fib_match_route" {
		attrs = append(attrs, "route_type", e.RouteType)
	}
	if e.Stage == "route_count" || e.Stage == "fib_match_count" {
		attrs = append(attrs, "routes", e.Routes)
	}
	if cause := safeCause(e.Cause); cause != "" {
		attrs = append(attrs, "cause", cause)
	}
	return attrs
}

// safeCause maps underlying syscall/context errors to a closed set of safe
// labels so arbitrary third-party error text cannot enter the system journal.
func safeCause(err error) string {
	if err == nil {
		return ""
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno.Error()
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "deadline_exceeded"
	}
	if errors.Is(err, context.Canceled) {
		return "canceled"
	}
	return "other"
}

// DiagnosticAttrs extracts safe slog key/value pairs when err wraps an
// EgressError.
func DiagnosticAttrs(err error) ([]any, bool) {
	var egressErr *EgressError
	if !errors.As(err, &egressErr) || egressErr == nil || egressErr.Stage == "" {
		return nil, false
	}
	return egressErr.LogAttrs(), true
}

func addrFamily(addr netip.Addr) string {
	if !addr.IsValid() {
		return ""
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return "ipv4"
	}
	if addr.Is6() {
		return "ipv6"
	}
	return ""
}

var (
	globalIPv6 = netip.MustParsePrefix("2000::/3")
	specialIPs = [...]netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),       // This network
		netip.MustParsePrefix("100.64.0.0/10"),   // Shared address space
		netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
		netip.MustParsePrefix("192.0.2.0/24"),    // Documentation
		netip.MustParsePrefix("192.88.99.0/24"),  // Deprecated 6to4 relay anycast
		netip.MustParsePrefix("198.18.0.0/15"),   // Benchmarking
		netip.MustParsePrefix("198.51.100.0/24"), // Documentation
		netip.MustParsePrefix("203.0.113.0/24"),  // Documentation
		netip.MustParsePrefix("240.0.0.0/4"),     // Reserved, including limited broadcast
		netip.MustParsePrefix("2001::/23"),       // IETF protocol assignments, including Teredo
		netip.MustParsePrefix("2001:db8::/32"),   // Documentation
		netip.MustParsePrefix("2002::/16"),       // 6to4
		netip.MustParsePrefix("3fff::/20"),       // Documentation
	}
)

// Allowed reports whether an address is eligible for public feed egress.
func Allowed(ip netip.Addr) bool {
	if ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || (ip.Is6() && !globalIPv6.Contains(ip)) {
		return false
	}
	for _, prefix := range specialIPs {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}
