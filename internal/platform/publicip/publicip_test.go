package publicip

import (
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestEgressRejectsInvalidInputsAndNonLinuxFailsClosed(t *testing.T) {
	_, err := EgressDevice(t.Context(), netip.Addr{}, nil)
	require.ErrorIs(t, err, ErrEgressNotAllowed, "invalid addr")
	_, err = EgressDevice(t.Context(), netip.MustParseAddr("fe80::1%eth0"), nil)
	require.ErrorIs(t, err, ErrEgressNotAllowed, "zoned addr")
	require.ErrorIs(t, BindEgressAddress(t.Context(), "not-an-endpoint", nil, nil), ErrEgressNotAllowed, "invalid endpoint")
	require.ErrorIs(t, BindSocketToDevice(nil, "wan0"), ErrEgressNotAllowed, "nil raw conn bind")
	require.ErrorIs(t, VerifySocketDevice(nil, "wan0"), ErrEgressNotAllowed, "nil raw conn verify")
	if runtime.GOOS != "linux" {
		_, err = EgressDevice(t.Context(), netip.MustParseAddr("8.8.8.8"), nil)
		require.ErrorIs(t, err, ErrEgressNotAllowed, "non-linux EgressDevice")
		require.ErrorIs(t, BindEgress(t.Context(), netip.MustParseAddr("8.8.8.8"), nil, nil), ErrEgressNotAllowed, "non-linux BindEgress")
	}
}

func TestEgressErrorRedactsTextAndProvidesDiagnostics(t *testing.T) {
	err := &EgressError{
		Stage:     "route_type",
		Family:    "ipv4",
		Device:    "ppp0",
		RouteType: 0,
		Cause:     syscall.ENETUNREACH,
	}
	require.Equal(t, ErrEgressNotAllowed.Error(), err.Error())
	require.ErrorIs(t, err, ErrEgressNotAllowed)
	attrs, ok := DiagnosticAttrs(fmt.Errorf("wrapped: %w", err))
	require.True(t, ok, "DiagnosticAttrs returned ok=false")
	want := []any{
		"stage", "route_type",
		"family", "ipv4",
		"device", "ppp0",
		"route_type", 0,
		"cause", syscall.ENETUNREACH.Error(),
	}
	require.Equal(t, want, attrs)

	unsafeCauseErr := &EgressError{
		Stage:  "route_get",
		Family: "ipv4",
		Cause:  errors.New("https://secret.example/sub?token=supersecret 192.0.2.55"),
	}
	unsafeAttrs, ok := DiagnosticAttrs(unsafeCauseErr)
	require.True(t, ok, "DiagnosticAttrs(unsafeCauseErr) returned ok=false")
	wantRedacted := []any{"stage", "route_get", "family", "ipv4", "cause", "other"}
	require.Equal(t, wantRedacted, unsafeAttrs)
	rendered := fmt.Sprint(unsafeAttrs)
	require.NotContains(t, rendered, "supersecret", "DiagnosticAttrs leaked arbitrary cause text")
	require.NotContains(t, rendered, "192.0.2.55", "DiagnosticAttrs leaked arbitrary cause text")

	routeCountAttrs, ok := DiagnosticAttrs(&EgressError{Stage: "route_count", Family: "ipv4", Routes: 0})
	require.True(t, ok, "DiagnosticAttrs(route_count) returned ok=false")
	wantCount := []any{"stage", "route_count", "family", "ipv4", "routes", 0}
	require.Equal(t, wantCount, routeCountAttrs)

	_, ok = DiagnosticAttrs(nil)
	require.False(t, ok, "DiagnosticAttrs(nil)")
	_, ok = DiagnosticAttrs(errors.New("plain"))
	require.False(t, ok, "DiagnosticAttrs(plain)")

	badErr := BindEgressAddress(t.Context(), "192.0.2.99:badport", nil, nil)
	badAttrs, ok := DiagnosticAttrs(badErr)
	require.True(t, ok, "BindEgressAddress diagnostic missing: %v", badErr)
	joined := fmt.Sprint(badAttrs)
	require.NotContains(t, joined, "192.0.2.99", "diagnostic attrs leaked endpoint")
	require.NotContains(t, joined, "badport", "diagnostic attrs leaked endpoint")
}
