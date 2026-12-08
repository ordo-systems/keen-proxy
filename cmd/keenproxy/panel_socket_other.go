//go:build !linux

package main

import (
	"log/slog"
	"net"
)

func panelListenConfig(*slog.Logger) net.ListenConfig { return net.ListenConfig{} }
