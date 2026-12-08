//go:build !linux

package main

import (
	"context"
	"log/slog"
	"net"
)

func listenPanel(ctx context.Context, address string, _ *slog.Logger) (net.Listener, error) {
	var cfg net.ListenConfig
	return cfg.Listen(ctx, "tcp", address)
}
