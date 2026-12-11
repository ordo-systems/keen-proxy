//go:build !linux

package engine

import (
	"net"

	"github.com/sagernet/sing-box/log"
)

func newPlatformLocalDelivery(logger log.ContextLogger) *localDeliveryTracker {
	return newLocalDeliveryTracker(logger, loadInterfaceLocalDelivery, nil)
}

func loadInterfaceLocalDelivery() (*localDeliverySnapshot, error) {
	assigned, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	return snapshotFromInterfaceAddrs(assigned)
}
