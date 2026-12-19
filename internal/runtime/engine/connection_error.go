package engine

import (
	"context"
	"net/netip"
	"strings"

	"github.com/sagernet/sing-box/log"
	N "github.com/sagernet/sing/common/network"
)

// connectionClose captures the ingress source before routing can change
// metadata. Router-local or uncertain sources leave the native log untouched.
func (s *inboundState) connectionClose(ctx context.Context, source netip.Addr, onClose N.CloseHandlerFunc) N.CloseHandlerFunc {
	if s == nil || s.onConnectionError == nil || s.local.receives(source) ||
		log.OverrideLevelFromContext(log.LevelError, ctx) > s.connectionLogLevel {
		return onClose
	}
	return func(err error) {
		if onClose != nil {
			onClose(err)
		}
		if err == nil {
			return
		}
		// The pinned core passes its wrapped dial error (including destination
		// and outbound) to the close handler before logging it. Do not copy
		// unrelated closes or try to correlate an asynchronous log line.
		message := err.Error()
		if strings.HasPrefix(message, "open connection to ") || strings.HasPrefix(message, "open packet connection to ") {
			s.onConnectionError(source, "connection: "+message)
		}
	}
}
