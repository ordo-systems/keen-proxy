//go:build !linux

package wanroles

import (
	"context"
	"net/netip"
)

func localAddresses(context.Context) map[int][]netip.Addr { return nil }
