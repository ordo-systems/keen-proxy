package api

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/journal"
)

// A pipe has no kernel buffer: a response flush stalls until its peer reads.
type journalPipeListener struct{ conns chan net.Conn }

func (l journalPipeListener) Accept() (net.Conn, error) {
	c, ok := <-l.conns
	if !ok {
		return nil, net.ErrClosed
	}
	return c, nil
}

func (l journalPipeListener) Close() error   { close(l.conns); return nil }
func (l journalPipeListener) Addr() net.Addr { return &net.TCPAddr{} }

func TestJournalStreamStalledWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, d := newServer()
		h := s.Handler()
		client, conn := net.Pipe()
		defer client.Close()
		defer conn.Close()
		ln := journalPipeListener{conns: make(chan net.Conn, 1)}
		ln.conns <- conn
		closed := make(chan struct{})
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer close(closed)
			r.RemoteAddr = lan
			h.ServeHTTP(w, r)
		})}
		defer srv.Close()
		go srv.Serve(ln)

		if err := client.SetDeadline(time.Now().Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		if _, err := fmt.Fprint(client, "GET /api/journal/system/stream HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(client), nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("stream status: %d", resp.StatusCode)
		}
		lines := bufio.NewScanner(resp.Body)
		for _, want := range []string{": ok", "", ": ping", ""} {
			if !lines.Scan() || lines.Text() != want {
				t.Fatalf("stream line = %q (%v), want %q", lines.Text(), lines.Err(), want)
			}
		}

		// The client stays connected but stops reading after the first heartbeat.
		d.journals[journal.System].Add(journal.Entry{Message: "stalled journal entry"})
		synctest.Wait()
		select {
		case <-closed:
			t.Fatal("healthy stream closed before the write deadline")
		default:
		}
		time.Sleep(6 * time.Second)
		synctest.Wait()
		select {
		case <-closed:
		default:
			t.Fatal("stalled write kept the stream open")
		}
		if lines.Scan() || lines.Err() != nil && !errors.Is(lines.Err(), io.ErrUnexpectedEOF) {
			t.Fatalf("stalled connection did not close: %q (%v)", lines.Text(), lines.Err())
		}
	})
}

func TestJournalStreamPeerDisconnect(t *testing.T) {
	for _, proto := range []int{1, 2} {
		t.Run(fmt.Sprintf("HTTP/%d", proto), func(t *testing.T) {
			s, _ := newServer()
			h := s.Handler()
			done := make(chan struct{})
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(done)
				r.RemoteAddr = lan
				h.ServeHTTP(w, r)
			}))
			if proto == 2 {
				srv.EnableHTTP2 = true
				srv.StartTLS()
			} else {
				srv.Start()
			}
			defer srv.Close()

			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/journal/system/stream", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer secret")
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK || resp.ProtoMajor != proto {
				t.Fatalf("stream opened with %s %s", resp.Proto, resp.Status)
			}

			// A local transport close should release the handler between heartbeats.
			srv.CloseClientConnections()
			select {
			case <-done:
				if ctx.Err() != nil {
					t.Fatal("stream only closed after the client request expired")
				}
			case <-ctx.Done():
				t.Fatal("closed connection kept its journal stream running")
			}
		})
	}
}

// ResponseRecorder writes in memory and needs no transport deadlines.
type journalRecorder struct{ *httptest.ResponseRecorder }

func (w journalRecorder) SetWriteDeadline(time.Time) error { return nil }

func TestJournalStreamCap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := newServer()
		h := s.Handler()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		cancellable, cancelStream := context.WithCancel(ctx)
		defer cancelStream()
		start := func(ctx context.Context, kind string) journalRecorder {
			r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/journal/"+kind+"/stream", nil)
			r.RemoteAddr = lan
			r.Header.Set("Authorization", "Bearer secret")
			w := journalRecorder{httptest.NewRecorder()}
			go h.ServeHTTP(w, r)
			synctest.Wait()
			return w
		}
		checkOpen := func(w journalRecorder) {
			t.Helper()
			if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), ": ok\n\n") {
				t.Fatalf("stream did not open: %d %s", w.Code, w.Body)
			}
		}
		checkFull := func() {
			t.Helper()
			w := start(ctx, "routes")
			if w.Code != http.StatusServiceUnavailable || w.Header().Get("Content-Type") == "text/event-stream" {
				t.Fatalf("stream over cap: %d %s", w.Code, w.Body)
			}
		}

		// All requests are healthy; staying open must not depend on stream age.
		checkOpen(start(cancellable, "system"))
		for range 7 {
			checkOpen(start(ctx, "audit"))
		}
		checkFull()
		if w := do(t, h, "GET", "/api/journal/routes", "", "secret", lan); w.Code != http.StatusOK {
			t.Fatalf("journal history while streams are full: %d %s", w.Code, w.Body)
		}

		time.Sleep(2 * time.Minute)
		checkFull()

		cancelStream()
		synctest.Wait()
		checkOpen(start(ctx, "routes"))
	})
}
