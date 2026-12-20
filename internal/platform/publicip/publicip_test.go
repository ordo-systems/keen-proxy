package publicip

import (
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

func TestEgressRejectsInvalidInputsAndNonLinuxFailsClosed(t *testing.T) {
	if _, err := EgressDevice(t.Context(), netip.Addr{}, nil); !errors.Is(err, ErrEgressNotAllowed) {
		t.Fatalf("invalid addr: got %v, want ErrEgressNotAllowed", err)
	}
	if _, err := EgressDevice(t.Context(), netip.MustParseAddr("fe80::1%eth0"), nil); !errors.Is(err, ErrEgressNotAllowed) {
		t.Fatalf("zoned addr: got %v, want ErrEgressNotAllowed", err)
	}
	if err := BindEgressAddress(t.Context(), "not-an-endpoint", nil, nil); !errors.Is(err, ErrEgressNotAllowed) {
		t.Fatalf("invalid endpoint: got %v, want ErrEgressNotAllowed", err)
	}
	if err := BindSocketToDevice(nil, "wan0"); !errors.Is(err, ErrEgressNotAllowed) {
		t.Fatalf("nil raw conn bind: got %v, want ErrEgressNotAllowed", err)
	}
	if err := VerifySocketDevice(nil, "wan0"); !errors.Is(err, ErrEgressNotAllowed) {
		t.Fatalf("nil raw conn verify: got %v, want ErrEgressNotAllowed", err)
	}
	if runtime.GOOS != "linux" {
		if _, err := EgressDevice(t.Context(), netip.MustParseAddr("8.8.8.8"), nil); !errors.Is(err, ErrEgressNotAllowed) {
			t.Fatalf("non-linux EgressDevice: got %v, want ErrEgressNotAllowed", err)
		}
		if err := BindEgress(t.Context(), netip.MustParseAddr("8.8.8.8"), nil, nil); !errors.Is(err, ErrEgressNotAllowed) {
			t.Fatalf("non-linux BindEgress: got %v, want ErrEgressNotAllowed", err)
		}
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
	if got := err.Error(); got != ErrEgressNotAllowed.Error() {
		t.Fatalf("Error() = %q, want %q", got, ErrEgressNotAllowed.Error())
	}
	if !errors.Is(err, ErrEgressNotAllowed) {
		t.Fatalf("errors.Is(%v, ErrEgressNotAllowed) = false, want true", err)
	}
	attrs, ok := DiagnosticAttrs(fmt.Errorf("wrapped: %w", err))
	if !ok {
		t.Fatal("DiagnosticAttrs returned ok=false, want true")
	}
	want := []any{
		"stage", "route_type",
		"family", "ipv4",
		"device", "ppp0",
		"route_type", 0,
		"cause", syscall.ENETUNREACH.Error(),
	}
	if !reflect.DeepEqual(attrs, want) {
		t.Fatalf("DiagnosticAttrs = %#v, want %#v", attrs, want)
	}

	unsafeCauseErr := &EgressError{
		Stage:  "route_get",
		Family: "ipv4",
		Cause:  errors.New("https://secret.example/sub?token=supersecret 192.0.2.55"),
	}
	unsafeAttrs, ok := DiagnosticAttrs(unsafeCauseErr)
	if !ok {
		t.Fatal("DiagnosticAttrs(unsafeCauseErr) returned ok=false")
	}
	wantRedacted := []any{"stage", "route_get", "family", "ipv4", "cause", "other"}
	if !reflect.DeepEqual(unsafeAttrs, wantRedacted) {
		t.Fatalf("unsafeCauseErr attrs = %#v, want %#v", unsafeAttrs, wantRedacted)
	}
	if rendered := fmt.Sprint(unsafeAttrs); strings.Contains(rendered, "supersecret") || strings.Contains(rendered, "192.0.2.55") {
		t.Fatalf("DiagnosticAttrs leaked arbitrary cause text: %v", unsafeAttrs)
	}

	routeCountAttrs, ok := DiagnosticAttrs(&EgressError{Stage: "route_count", Family: "ipv4", Routes: 0})
	if !ok {
		t.Fatal("DiagnosticAttrs(route_count) returned ok=false")
	}
	wantCount := []any{"stage", "route_count", "family", "ipv4", "routes", 0}
	if !reflect.DeepEqual(routeCountAttrs, wantCount) {
		t.Fatalf("route_count attrs = %#v, want %#v", routeCountAttrs, wantCount)
	}

	if _, ok := DiagnosticAttrs(nil); ok {
		t.Fatal("DiagnosticAttrs(nil) = true, want false")
	}
	if _, ok := DiagnosticAttrs(errors.New("plain")); ok {
		t.Fatal("DiagnosticAttrs(plain) = true, want false")
	}

	badErr := BindEgressAddress(t.Context(), "192.0.2.99:badport", nil, nil)
	badAttrs, ok := DiagnosticAttrs(badErr)
	if !ok {
		t.Fatalf("BindEgressAddress diagnostic missing: %v", badErr)
	}
	joined := fmt.Sprint(badAttrs)
	if strings.Contains(joined, "192.0.2.99") || strings.Contains(joined, "badport") {
		t.Fatalf("diagnostic attrs leaked endpoint: %v", badAttrs)
	}
}
