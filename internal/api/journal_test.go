package api

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestClientNameOnlyInLivePanel(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	file := filepath.Join(t.TempDir(), "routes.jsonl")
	j := journal.New(journal.Options{File: file, Memory: 20, MaxBytes: 1 << 16})
	defer j.Close()
	d.journals[journal.Routes] = j
	for _, network := range []string{"tcp", "dns"} {
		entry := j.Add(journal.Entry{Network: network, Client: "192.0.2.10:123", ClientName: "Desk phone", Host: "example.org"})
		masked := supportEntry(journal.Routes, entry, archiveAliases())
		require.Empty(t, masked.ClientName, "masked entry: %+v", masked)
		require.NotEqual(t, entry.Client, masked.Client, "masked entry: %+v", masked)
	}
	j.Add(journal.Entry{Client: "192.0.2.10:456"})
	for _, q := range []string{"desk", "192.0.2.10"} {
		w := do(t, h, "GET", "/api/journal/routes?q="+q, "", "secret", lan)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
		require.Equal(t, 2, strings.Count(w.Body.String(), `"client_name":"Desk phone"`), w.Body.String())
		require.Contains(t, w.Body.String(), "192.0.2.10:123")
	}
	export := do(t, h, "GET", "/api/journal/routes/export", "", "secret", lan)
	require.Equal(t, http.StatusOK, export.Code, export.Body.String())
	require.NotContains(t, export.Body.String(), "Desk phone")
	require.NotContains(t, export.Body.String(), `"client_name"`)
	require.Contains(t, export.Body.String(), "example.org")
	raw, err := os.ReadFile(file)
	require.NoError(t, err)
	require.Contains(t, string(raw), "example.org")
	require.NotContains(t, string(raw), "Desk phone")
	require.NotContains(t, string(raw), `"client_name"`)
	w := do(t, h, "GET", "/api/devices", "", "secret", lan)
	require.Equal(t, http.StatusOK, w.Code)
	require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
}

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

		require.NoError(t, client.SetDeadline(time.Now().Add(time.Minute)))
		_, err := fmt.Fprint(client, "GET /api/journal/system/stream HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret\r\n\r\n")
		require.NoError(t, err)
		resp, err := http.ReadResponse(bufio.NewReader(client), nil)
		require.NoError(t, err)
		defer resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode, "stream status")
		lines := bufio.NewScanner(resp.Body)
		for _, want := range []string{": ok", "", ": ping", ""} {
			require.True(t, lines.Scan(), "stream scan error: %v, want %q", lines.Err(), want)
			require.Equal(t, want, lines.Text(), "stream line")
		}

		// The client stays connected but stops reading after the first heartbeat.
		d.journals[journal.System].Add(journal.Entry{Message: "stalled journal entry"})
		synctest.Wait()
		select {
		case <-closed:
			require.Fail(t, "healthy stream closed before the write deadline")
		default:
		}
		time.Sleep(6 * time.Second)
		synctest.Wait()
		select {
		case <-closed:
		default:
			require.Fail(t, "stalled write kept the stream open")
		}
		require.False(t, lines.Scan(), "stalled connection did not close: %q (%v)", lines.Text(), lines.Err())
		if lines.Err() != nil {
			require.ErrorIs(t, lines.Err(), io.ErrUnexpectedEOF, "stalled connection did not close: %q (%v)", lines.Text(), lines.Err())
		}
	})
}

func TestJournalStreamPeerDisconnect(t *testing.T) {
	for _, proto := range []int{1, 2} {
		t.Run(fmt.Sprintf("HTTP/%d", proto), func(t *testing.T) {
			s, d := newServer()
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
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/journal/routes/stream", nil)
			require.NoError(t, err)
			req.Header.Set("Authorization", "Bearer secret")
			resp, err := srv.Client().Do(req)
			require.NoError(t, err)
			defer resp.Body.Close()
			require.Equal(t, http.StatusOK, resp.StatusCode, "stream opened with %s %s", resp.Proto, resp.Status)
			require.Equal(t, proto, resp.ProtoMajor, "stream opened with %s %s", resp.Proto, resp.Status)
			for name, want := range map[string]string{
				"Content-Type":      "text/event-stream",
				"Cache-Control":     "no-cache, no-store",
				"X-Accel-Buffering": "no",
			} {
				assert.Equal(t, want, resp.Header.Get(name), "header %s", name)
			}

			d.journals[journal.Routes].Add(journal.Entry{Network: "dns", Client: "192.0.2.2:53", ClientName: "Desk phone"})
			e := readStreamEntry(t, bufio.NewReader(resp.Body))
			require.Equal(t, "Desk phone", e.ClientName, "entry: %+v", e)
			require.Equal(t, "192.0.2.2:53", e.Client, "entry: %+v", e)

			// A local transport close should release the handler between heartbeats.
			srv.CloseClientConnections()
			select {
			case <-done:
				require.NoError(t, ctx.Err(), "stream only closed after the client request expired")
			case <-ctx.Done():
				require.Fail(t, "closed connection kept its journal stream running")
			}
		})
	}
}

// ResponseRecorder writes in memory and needs no transport deadlines.
type journalRecorder struct {
	*httptest.ResponseRecorder
	report func()
}

func (*journalRecorder) SetWriteDeadline(time.Time) error { return nil }

func (w *journalRecorder) Flush() {
	w.ResponseRecorder.Flush()
	w.reportResponse()
}

func (w *journalRecorder) reportResponse() {
	if w.report != nil {
		w.report()
		w.report = nil
	}
}

func TestJournalStreamCap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := newServer()
		h := s.Handler()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		cancellable, cancelStream := context.WithCancel(ctx)
		defer cancelStream()
		type response struct {
			code              int
			contentType, body string
		}
		start := func(ctx context.Context, kind string) response {
			r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/journal/"+kind+"/stream", nil)
			r.RemoteAddr = lan
			r.Header.Set("Authorization", "Bearer secret")
			w := &journalRecorder{ResponseRecorder: httptest.NewRecorder()}
			reported := make(chan response, 1)
			// Snapshot on the response goroutine; later heartbeats still own the recorder.
			w.report = func() {
				reported <- response{w.Code, w.Header().Get("Content-Type"), w.Body.String()}
			}
			go func() {
				h.ServeHTTP(w, r)
				w.reportResponse() // A rejected request completes without flushing.
			}()
			synctest.Wait()
			select {
			case result := <-reported:
				return result
			default:
				require.Fail(t, "request did not respond")
				return response{}
			}
		}
		checkOpen := func(w response) {
			t.Helper()
			require.Equal(t, http.StatusOK, w.code, "stream did not open: %s", w.body)
			require.Contains(t, w.body, ": ok\n\n", "stream did not open")
		}
		checkFull := func() {
			t.Helper()
			w := start(ctx, "routes")
			require.Equal(t, http.StatusServiceUnavailable, w.code, "stream over cap: %s", w.body)
			require.NotEqual(t, "text/event-stream", w.contentType, "stream over cap: %s", w.body)
		}

		// All requests are healthy; staying open must not depend on stream age.
		checkOpen(start(cancellable, "system"))
		for range 7 {
			checkOpen(start(ctx, "audit"))
		}
		checkFull()
		w := do(t, h, "GET", "/api/journal/routes", "", "secret", lan)
		require.Equal(t, http.StatusOK, w.Code, "journal history while streams are full: %s", w.Body)

		time.Sleep(2 * time.Minute)
		checkFull()

		cancelStream()
		synctest.Wait()
		checkOpen(start(ctx, "routes"))
	})
}

func TestJournalStreamMatchesHistoryOnOneLine(t *testing.T) {
	for _, tt := range []struct{ name, sep string }{
		{"line feed", "\n"},
		{"carriage return", "\r"},
		{"line separator", "\u2028"},
		{"paragraph separator", "\u2029"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, d := newServer()
			h := s.Handler()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				r.RemoteAddr = lan
				h.ServeHTTP(w, r)
			}))
			defer srv.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/journal/system/stream", nil)
			require.NoError(t, err)
			req.Header.Set("Authorization", "Bearer secret")
			resp, err := srv.Client().Do(req)
			require.NoError(t, err)
			defer resp.Body.Close()
			stream := bufio.NewReader(resp.Body)
			line, err := stream.ReadString('\n')
			require.NoError(t, err, "stream start")
			require.Equal(t, ": ok\n", line, "stream start")

			// The second identical record is delivered as a Count update of the first.
			log := slog.New(journal.NewHandler(slog.NewTextHandler(io.Discard, nil), d.journals[journal.System]))
			log.Warn("before"+tt.sep+"after", "id", "x"+tt.sep+"y")
			log.Warn("before"+tt.sep+"after", "id", "x"+tt.sep+"y")
			live := []journal.Entry{readStreamEntry(t, stream), readStreamEntry(t, stream)}

			rec := do(t, h, http.MethodGet, "/api/journal/system", "", "secret", lan)
			var history journal.Page
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &history), "history = %s", rec.Body)
			require.Len(t, history.Entries, 1, "history = %s", rec.Body)
			const want = "before\uFFFDafter id=x\uFFFDy"
			require.Equal(t, want, history.Entries[0].Message, "history message")
			for i, e := range live {
				require.Equal(t, want, e.Message, "live entry %d message", i)
			}
			require.Equal(t, live[0].ID, live[1].ID, "repeat was not a count update: %+v", live)
			require.Equal(t, 2, live[1].Count, "repeat was not a count update: %+v", live)
			copied := journal.Format(journal.System, live[1])
			require.False(t, strings.ContainsAny(copied, "\r\n\u2028\u2029"), "updated row copies across lines: %q", copied)
		})
	}
}

func TestSystemClientConnectionErrorPageAndStream(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	const source = "2001:db8::78"
	const native = "connection: open connection to [2001:db8::22]:22 using outbound/direct[direct]: i/o timeout"
	const want = "Client connection error from " + source + ": " + native

	for _, path := range []string{"/api/journal/system", "/api/journal/system/stream"} {
		require.Equal(t, http.StatusUnauthorized, do(t, h, http.MethodGet, path, "", "", lan).Code, "unauthorized %s", path)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.RemoteAddr = lan
		h.ServeHTTP(w, r)
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/journal/system/stream", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer secret")
	resp, err := srv.Client().Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	stream := bufio.NewReader(resp.Body)
	require.Equal(t, http.StatusOK, resp.StatusCode, "stream start status")
	line, err := stream.ReadString('\n')
	require.NoError(t, err, "stream start")
	require.Equal(t, ": ok\n", line, "stream start")

	system := d.journals[journal.System]
	system.AddConnectionError(netip.MustParseAddr(source), native)
	system.Add(journal.Entry{Source: "sing-box", Level: "ERROR", Message: native})
	live, original := readStreamEntry(t, stream), readStreamEntry(t, stream)
	require.Equal(t, want, live.Message, "want private diagnostic")
	require.Equal(t, native, original.Message, "want unchanged native row")

	// Match a fragment spanning the browser's displayed source and error.
	const path = "/api/journal/system?q=2001:DB8::78%3A+connection%3A&source=sing-box"
	for _, filter := range []struct {
		level string
		rows  int
	}{{"ERROR", 1}, {"WARN", 0}} {
		w := do(t, h, http.MethodGet, path+"&level="+filter.level, "", "secret", lan)
		var page journal.Page
		require.Equal(t, http.StatusOK, w.Code, "filtered system page: %s", w.Body)
		require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &page), "filtered system page: %s", w.Body)
		require.Len(t, page.Entries, filter.rows, "filtered system page: %s", w.Body)
		if filter.rows == 1 {
			require.Equal(t, live.ID, page.Entries[0].ID, "history did not return the same message-only diagnostic: %+v", page.Entries[0])
			require.Equal(t, want, page.Entries[0].Message, "history did not return the same message-only diagnostic: %+v", page.Entries[0])
			require.Empty(t, page.Entries[0].Client, "history did not return the same message-only diagnostic: %+v", page.Entries[0])
		}
	}

	w := do(t, h, http.MethodGet, "/api/journal/system/export", "", "secret", lan)
	body := w.Body.String()
	require.Equal(t, http.StatusOK, w.Code, "system export did not retain only the native row: %s", body)
	require.Equal(t, 1, strings.Count(body, native), "system export did not retain only the native row: %s", body)
	require.NotContains(t, body, source, "system export did not retain only the native row")
}

// readStreamEntry decodes the next server-sent journal entry, skipping comments.
func readStreamEntry(t *testing.T, r *bufio.Reader) journal.Entry {
	t.Helper()
	for {
		line, err := r.ReadString('\n')
		require.NoError(t, err, "read stream")
		data, ok := strings.CutPrefix(line, "data: ")
		if !ok {
			continue
		}
		var e struct {
			journal.Entry
			Name string `json:"client_name"`
		}
		require.NoError(t, json.Unmarshal([]byte(data), &e), "decode %q", data)
		e.Entry.ClientName = e.Name
		return e.Entry
	}
}
