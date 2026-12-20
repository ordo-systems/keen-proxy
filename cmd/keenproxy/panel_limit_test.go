package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/demo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func startPanelWithLimit(t *testing.T, maxConnections int) (string, context.CancelFunc, <-chan error) {
	t.Helper()
	cfg, _ := panelTransportConfig(t, false)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	var logs strings.Builder
	log := slog.New(slog.NewTextHandler(&logs, nil))
	listening := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- serveAPIWithLimit(ctx, cfg.API, demo.New(cfg), nil, log, func(context.Context) {
			close(listening)
		}, maxConnections)
	}()
	select {
	case <-listening:
	case err := <-done:
		cancel()
		require.FailNowf(t, "panel server stopped before listening", "%v", err)
	case <-ctx.Done():
		cancel()
		require.FailNowf(t, "panel server did not start", "%v", ctx.Err())
	}
	_, host, ok := strings.Cut(logs.String(), "addr=http://")
	if !ok {
		cancel()
		require.FailNowf(t, "startup did not announce http addr", "%s", logs.String())
	}
	return strings.TrimSpace(host), cancel, done
}

func dialKeepAliveSession(t *testing.T, addr string) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	require.NoError(t, err, "dial %s", addr)
	t.Cleanup(func() { conn.Close() })
	br := bufio.NewReader(conn)
	require.NoError(t, sendSessionRequest(conn, br), "initial session request on %s", addr)
	return conn, br
}

func sendSessionRequest(conn net.Conn, br *bufio.Reader) error {
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return err
	}
	if _, err := io.WriteString(conn, "GET /api/session HTTP/1.1\r\nHost: localhost\r\n\r\n"); err != nil {
		return err
	}
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(io.Discard, resp.Body)
	closeErr := resp.Body.Close()
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return err
	}
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	return nil
}

func TestPanelConnectionLimitBlocksExtraUntilSlotFreed(t *testing.T) {
	host, cancel, done := startPanelWithLimit(t, 2)
	defer func() {
		cancel()
		select {
		case err := <-done:
			assert.NoError(t, err, "panel server")
		case <-time.After(3 * time.Second):
			assert.Fail(t, "panel server did not stop")
		}
	}()

	// Occupy both connection slots with active keep-alive connections.
	c1, _ := dialKeepAliveSession(t, host)
	c2, _ := dialKeepAliveSession(t, host)
	defer c2.Close()

	// A third connection must not be accepted and served while both slots are held.
	c3, err := net.DialTimeout("tcp", host, 2*time.Second)
	require.NoError(t, err, "dial extra connection")
	defer c3.Close()
	br3 := bufio.NewReader(c3)
	extraDone := make(chan error, 1)
	go func() {
		extraDone <- sendSessionRequest(c3, br3)
	}()

	select {
	case err := <-extraDone:
		require.FailNowf(t, "extra connection completed while listener was at cap", "err=%v", err)
	case <-time.After(150 * time.Millisecond):
	}

	// Closing one held connection frees a slot so the waiting connection is served.
	require.NoError(t, c1.Close(), "close c1")
	select {
	case err := <-extraDone:
		require.NoError(t, err, "extra connection failed after slot freed")
	case <-time.After(2 * time.Second):
		require.FailNow(t, "extra connection was not served after freeing a slot")
	}
}

func TestPanelConnectionLimitShutdownWhenFull(t *testing.T) {
	host, cancel, done := startPanelWithLimit(t, 2)

	// Fill all slots and queue one extra connection before triggering shutdown.
	c1, _ := dialKeepAliveSession(t, host)
	c2, _ := dialKeepAliveSession(t, host)
	defer c1.Close()
	defer c2.Close()

	c3, err := net.DialTimeout("tcp", host, 2*time.Second)
	require.NoError(t, err, "dial queued connection")
	defer c3.Close()

	cancel()
	select {
	case err := <-done:
		require.NoError(t, err, "panel server shutdown error")
	case <-time.After(2 * time.Second):
		require.FailNow(t, "panel server did not shut down promptly while all slots were full")
	}
}

func TestPanelSaturationDoesNotBlockLocalTCPForwarder(t *testing.T) {
	host, cancel, done := startPanelWithLimit(t, 2)
	defer func() {
		cancel()
		select {
		case err := <-done:
			assert.NoError(t, err, "panel server")
		case <-time.After(3 * time.Second):
			assert.Fail(t, "panel server did not stop")
		}
	}()

	// Saturate the panel listener and queue an extra peer.
	c1, _ := dialKeepAliveSession(t, host)
	c2, _ := dialKeepAliveSession(t, host)
	defer c1.Close()
	defer c2.Close()

	c3, err := net.DialTimeout("tcp", host, 2*time.Second)
	require.NoError(t, err, "dial queued panel connection")
	defer c3.Close()
	extraDone := make(chan error, 1)
	go func() {
		extraDone <- sendSessionRequest(c3, bufio.NewReader(c3))
	}()

	// Run an independent local TCP forwarding fixture in the same process.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err, "listen echo backend")
	defer echoLn.Close()
	go func() {
		for {
			conn, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()

	fwdLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err, "listen tcp forwarder")
	defer fwdLn.Close()
	go func() {
		for {
			downstream, err := fwdLn.Accept()
			if err != nil {
				return
			}
			go func(ds net.Conn) {
				defer ds.Close()
				upstream, err := net.DialTimeout("tcp", echoLn.Addr().String(), 2*time.Second)
				if err != nil {
					return
				}
				defer upstream.Close()
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					_, _ = io.Copy(upstream, ds)
					if tc, ok := upstream.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
				}()
				go func() {
					defer wg.Done()
					_, _ = io.Copy(ds, upstream)
					if tc, ok := ds.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
				}()
				wg.Wait()
			}(downstream)
		}
	}()

	// Pass traffic concurrently through the forwarder with more connections than
	// the panel cap while the panel listener remains saturated.
	const forwarderFlows = 6
	var wg sync.WaitGroup
	errCh := make(chan error, forwarderFlows)
	for i := range forwarderFlows {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			conn, err := net.DialTimeout("tcp", fwdLn.Addr().String(), 2*time.Second)
			if err != nil {
				errCh <- fmt.Errorf("flow %d dial: %w", id, err)
				return
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
				errCh <- fmt.Errorf("flow %d deadline: %w", id, err)
				return
			}
			payload := []byte(fmt.Sprintf("forwarded-payload-%d", id))
			if _, err := conn.Write(payload); err != nil {
				errCh <- fmt.Errorf("flow %d write: %w", id, err)
				return
			}
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
			got, err := io.ReadAll(conn)
			if err != nil {
				errCh <- fmt.Errorf("flow %d read: %w", id, err)
				return
			}
			if !bytes.Equal(got, payload) {
				errCh <- fmt.Errorf("flow %d got %q, want %q", id, got, payload)
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		require.NoError(t, err)
	}

	// Confirm the queued panel connection is still blocked until a panel slot frees.
	select {
	case err := <-extraDone:
		require.FailNowf(t, "queued panel connection was served before a slot freed", "err=%v", err)
	default:
	}

	if err := c1.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		require.NoError(t, err, "close c1")
	}
	select {
	case err := <-extraDone:
		require.NoError(t, err, "queued panel connection failed after slot freed")
	case <-time.After(2 * time.Second):
		require.FailNow(t, "queued panel connection was not served after freeing a slot")
	}
}
