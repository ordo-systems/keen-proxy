package dnsfront

import (
	"context"
	"net"
	"sync"
	"time"
)

// Admission gates listener responses across configuration changes. Its zero
// value rejects requests, and a suspended generation cannot publish again.
type Admission struct {
	mu         sync.RWMutex
	generation chan struct{} // nil while suspended, closed when retired
}

// Suspend invalidates current requests and waits for any admitted write.
func (a *Admission) Suspend() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.generation != nil {
		close(a.generation)
		a.generation = nil
	}
}

// FenceReplies runs a short policy transition between admitted socket writes.
func (a *Admission) FenceReplies(update func()) {
	a.mu.Lock()
	defer a.mu.Unlock()
	update()
}

// Resume admits new requests after the routing policy is ready.
func (a *Admission) Resume() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.generation == nil {
		a.generation = make(chan struct{})
	}
}

func (a *Admission) begin(ctx context.Context, snapshot func(context.Context) context.Context) (context.Context, <-chan struct{}) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.generation != nil && snapshot != nil {
		ctx = snapshot(ctx)
	}
	return ctx, a.generation
}

// admit holds the read lock on success, fencing observation or a socket write
// against Apply. Callers must never hold it while waiting for routing updates.
func (a *Admission) admit(generation <-chan struct{}) bool {
	a.mu.RLock()
	if a.generation != generation {
		a.mu.RUnlock()
		return false
	}
	return true
}

const socketWriteTimeout = time.Second

// miekg/dns does not apply its WriteTimeout to accepted TCP connections.
type deadlineListener struct{ net.Listener }

func (l deadlineListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return deadlineConn{conn}, nil
}

type deadlineConn struct{ net.Conn }

func (c deadlineConn) Write(data []byte) (int, error) {
	if err := c.SetWriteDeadline(time.Now().Add(socketWriteTimeout)); err != nil {
		c.Conn.Close()
		return 0, err
	}
	n, err := c.Conn.Write(data)
	if err != nil {
		// A partial DNS/TCP frame makes this stream unusable for the next reply.
		c.Conn.Close()
	}
	return n, err
}
