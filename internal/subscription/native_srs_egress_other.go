//go:build !linux

package subscription

import "context"

func checkNativeSRSEgress(context.Context, string, []string) error {
	return errFeedDestination
}
