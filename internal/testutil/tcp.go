// Package testutil provides shared fixtures for Go tests.
package testutil

import (
	"math/rand/v2"
	"net"
	"strconv"
	"testing"
)

// ReserveTCPRange holds consecutive IPv4 wildcard TCP ports until released
// by the caller or test cleanup. Avoid the usual OS ephemeral port ranges.
func ReserveTCPRange(t testing.TB, count int) (int, []net.Listener) {
	t.Helper()
	for range 50 {
		base := 20000 + rand.IntN(10000-count)
		sockets := make([]net.Listener, 0, count)
		for port := base; port < base+count; port++ {
			ln, err := net.Listen("tcp4", "0.0.0.0:"+strconv.Itoa(port))
			if err != nil {
				break
			}
			sockets = append(sockets, ln)
		}
		if len(sockets) == count {
			t.Cleanup(func() { CloseTCPRange(sockets) })
			return base, sockets
		}
		CloseTCPRange(sockets)
	}
	t.Fatalf("cannot reserve %d consecutive TCP ports", count)
	return 0, nil
}

// CloseTCPRange releases the selected reservations before the test binds them.
func CloseTCPRange(sockets []net.Listener) {
	for _, ln := range sockets {
		ln.Close()
	}
}
