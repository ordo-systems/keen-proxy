//go:build !linux

package publicip

import (
	"context"
	"net/netip"
	"syscall"
)

func BindEgressAddress(_ context.Context, _ string, _ []string, _ syscall.RawConn) error {
	return ErrEgressNotAllowed
}

func BindEgress(_ context.Context, _ netip.Addr, _ []string, _ syscall.RawConn) error {
	return ErrEgressNotAllowed
}

func BindSocketToDevice(_ syscall.RawConn, _ string) error {
	return ErrEgressNotAllowed
}

func VerifySocketDevice(_ syscall.RawConn, _ string) error {
	return ErrEgressNotAllowed
}

func EgressDevice(_ context.Context, _ netip.Addr, _ []string) (string, error) {
	return "", ErrEgressNotAllowed
}
