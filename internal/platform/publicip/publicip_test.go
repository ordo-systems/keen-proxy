package publicip

import (
	"errors"
	"net/netip"
	"runtime"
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
