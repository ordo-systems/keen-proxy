//go:build !linux

package publicip

import (
	"context"
	"net/netip"
	"syscall"
)

func BindEgressAddress(_ context.Context, _ string, _ []string, _ syscall.RawConn) error {
	return &EgressError{Stage: "unsupported_platform"}
}

func BindEgress(_ context.Context, addr netip.Addr, _ []string, _ syscall.RawConn) error {
	return &EgressError{Stage: "unsupported_platform", Family: addrFamily(addr)}
}

func BindSocketToDevice(_ syscall.RawConn, device string) error {
	return &EgressError{Stage: "unsupported_platform", Device: device}
}

func VerifySocketDevice(_ syscall.RawConn, device string) error {
	return &EgressError{Stage: "unsupported_platform", Device: device}
}

func EgressDevice(_ context.Context, addr netip.Addr, _ []string) (string, error) {
	return "", &EgressError{Stage: "unsupported_platform", Family: addrFamily(addr)}
}
