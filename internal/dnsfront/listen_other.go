//go:build !linux

package dnsfront

import (
	"errors"
	"net"
)

func boundDNSListenConfig(_ string, _ int, _ uint32) (net.ListenConfig, error) {
	return net.ListenConfig{}, errors.New("binding DNS listeners to a device is supported only on Linux")
}
