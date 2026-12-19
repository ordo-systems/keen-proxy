package subscription

import (
	"context"
	"errors"
	"net/netip"
	"syscall"

	"github.com/ordo-systems/keen-proxy/internal/platform/publicip"
)

// bindNativeSRSEgress constrains the actual socket before connect. Policy
// routing can choose a different interface once the TCP ports are known.
func bindNativeSRSEgress(ctx context.Context, address string, lan []string, raw syscall.RawConn) error {
	err := publicip.BindEgressAddress(ctx, address, lan, raw)
	if errors.Is(err, publicip.ErrEgressNotAllowed) {
		return errFeedDestination
	}
	return err
}

// nativeSRSEgressDevice checks the route for the numeric IP chosen by dialFeed.
func nativeSRSEgressDevice(ctx context.Context, address string, lan []string) (string, error) {
	endpoint, err := netip.ParseAddrPort(address)
	if err != nil {
		return "", errFeedDestination
	}
	device, err := publicip.EgressDevice(ctx, endpoint.Addr(), lan)
	if errors.Is(err, publicip.ErrEgressNotAllowed) {
		return "", errFeedDestination
	}
	return device, err
}
