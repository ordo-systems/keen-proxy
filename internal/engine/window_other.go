//go:build !linux

package engine

import (
	"context"
	"net"

	"github.com/sagernet/sing-box/adapter/outbound"
)

// The experiment requires Linux TCP_SAVE_SYN and TCP_WINDOW_CLAMP.
func registerWindowDirect(*outbound.Registry)                          {}
func enableSavedSYN(*net.TCPListener) bool                             { return false }
func withClientWindow(ctx context.Context, _ net.Conn) context.Context { return ctx }
