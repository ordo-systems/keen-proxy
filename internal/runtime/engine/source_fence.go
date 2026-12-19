package engine

import (
	"errors"
	"maps"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	N "github.com/sagernet/sing/common/network"
)

var errQuarantinedSource = errors.New("intercepted source is quarantined")

// sourceFence belongs to the Engine, not a particular core or firewall
// generation. Only sources with a bound client policy need TCP tracking.
type sourceFence struct {
	mu      sync.Mutex
	tracked map[netip.Addr]struct{}
	blocked atomic.Pointer[map[netip.Addr]struct{}]
	streams map[netip.Addr]map[*fencedStream]struct{}
}

type fencedStream struct{ net.Conn }

// TrackBoundSources takes ownership of the immutable set for the active core.
// The post-start hook calls it before interception starts accepting traffic.
func (e *Engine) TrackBoundSources(sources map[netip.Addr]struct{}) {
	f := &e.sourceFence
	f.mu.Lock()
	f.tracked = sources
	f.mu.Unlock()
}

// QuarantineSources blocks admission and retires only the affected TCP streams.
func (e *Engine) QuarantineSources(sources map[netip.Addr]struct{}) error {
	f := &e.sourceFence
	f.mu.Lock()
	var closeStreams []*fencedStream
	blocked := make(map[netip.Addr]struct{}, len(sources))
	if previous := f.blocked.Load(); previous != nil {
		maps.Copy(blocked, *previous)
	}
	for addr := range sources {
		blocked[addr] = struct{}{}
		for stream := range f.streams[addr] {
			closeStreams = append(closeStreams, stream)
		}
	}
	f.blocked.Store(&blocked)
	f.mu.Unlock()
	var err error
	for _, stream := range closeStreams {
		// Abort rather than drain a TCP stream that belongs to the old owner.
		if conn, ok := stream.Conn.(*net.TCPConn); ok {
			_ = conn.SetLinger(0)
		}
		if closeErr := stream.Close(); !errors.Is(closeErr, net.ErrClosed) {
			err = errors.Join(err, closeErr)
		}
	}
	return err
}

// ClearSourceQuarantine admits quarantined sources after recovery is committed.
func (e *Engine) ClearSourceQuarantine() {
	f := &e.sourceFence
	f.mu.Lock()
	f.blocked.Store(nil)
	f.mu.Unlock()
}

// SourceQuarantined reports the current interception admission policy for addr.
func (e *Engine) SourceQuarantined(addr netip.Addr) bool {
	return e.sourceFence.quarantined(addr.Unmap())
}

func (f *sourceFence) tcp(addr netip.Addr, conn net.Conn, onClose N.CloseHandlerFunc) (N.CloseHandlerFunc, bool) {
	if f == nil {
		return onClose, true
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.quarantined(addr) {
		return onClose, false
	}
	if _, tracked := f.tracked[addr]; !tracked {
		return onClose, true
	}
	stream := &fencedStream{conn}
	if f.streams == nil {
		f.streams = make(map[netip.Addr]map[*fencedStream]struct{})
	}
	if f.streams[addr] == nil {
		f.streams[addr] = make(map[*fencedStream]struct{})
	}
	f.streams[addr][stream] = struct{}{}
	return N.AppendClose(onClose, func(error) {
		f.mu.Lock()
		delete(f.streams[addr], stream)
		if len(f.streams[addr]) == 0 {
			delete(f.streams, addr)
		}
		f.mu.Unlock()
	}), true
}

// quarantined reads the latest policy without serializing network operations.
// Operations already past their final admission check can finish in flight.
func (f *sourceFence) quarantined(addr netip.Addr) bool {
	if f == nil {
		return false
	}
	if blocked := f.blocked.Load(); blocked != nil {
		_, found := (*blocked)[addr]
		return found
	}
	return false
}
