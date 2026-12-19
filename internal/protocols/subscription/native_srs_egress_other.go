//go:build !linux

package subscription

import (
	"context"
	"syscall"
)

func bindNativeSRSEgress(context.Context, string, []string, syscall.RawConn) error {
	return errFeedDestination
}
