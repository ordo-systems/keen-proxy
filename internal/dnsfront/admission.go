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
	generation uint64
	open       bool
}

// Suspend invalidates current requests and waits for any admitted write.
func (a *Admission) Suspend() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.open = false
	a.generation++
}

// Resume admits new requests after the routing policy is ready.
func (a *Admission) Resume() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.open = true
}

func (a *Admission) begin(ctx context.Context, snapshot func(context.Context) context.Context) (context.Context, uint64, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.open && snapshot != nil {
		ctx = snapshot(ctx)
	}
	return ctx, a.generation, a.open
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
