package api

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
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
		if masked := supportEntry(journal.Routes, entry, archiveAliases()); masked.ClientName != "" || masked.Client == entry.Client {
			t.Fatal(masked)
		}
	}
	j.Add(journal.Entry{Client: "192.0.2.10:456"})
	for _, q := range []string{"desk", "192.0.2.10"} {
		w := do(t, h, "GET", "/api/journal/routes?q="+q, "", "secret", lan)
		if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || strings.Count(w.Body.String(), `"client_name":"Desk phone"`) != 2 || !strings.Contains(w.Body.String(), "192.0.2.10:123") {
			t.Fatal(w.Body.String())
		}
	}
	export := do(t, h, "GET", "/api/journal/routes/export", "", "secret", lan)
	if export.Code != 200 || strings.Contains(export.Body.String(), "Desk phone") || strings.Contains(export.Body.String(), `"client_name"`) || !strings.Contains(export.Body.String(), "example.org") {
		t.Fatal(export.Body.String())
	}
	raw, err := os.ReadFile(file)
	if err != nil || !strings.Contains(string(raw), "example.org") || strings.Contains(string(raw), "Desk phone") || strings.Contains(string(raw), `"client_name"`) {
		t.Fatal(err, string(raw))
	}
	if w := do(t, h, "GET", "/api/devices", "", "secret", lan); w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(w.Code, w.Header())
	}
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
			for name, want := range map[string]string{
				"Content-Type":      "text/event-stream",
				"Cache-Control":     "no-cache, no-store",
				"X-Accel-Buffering": "no",
			} {
				if got := resp.Header.Get(name); got != want {
					t.Errorf("%s = %q, want %q", name, got, want)
				}
			}

			d.journals[journal.Routes].Add(journal.Entry{Network: "dns", Client: "192.0.2.2:53", ClientName: "Desk phone"})
			if e := readStreamEntry(t, bufio.NewReader(resp.Body)); e.ClientName != "Desk phone" || e.Client != "192.0.2.2:53" {
				t.Fatal(e)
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
				t.Fatal("request did not respond")
				return response{}
			}
		}
		checkOpen := func(w response) {
			t.Helper()
			if w.code != http.StatusOK || !strings.Contains(w.body, ": ok\n\n") {
				t.Fatalf("stream did not open: %d %s", w.code, w.body)
			}
		}
		checkFull := func() {
			t.Helper()
			w := start(ctx, "routes")
			if w.code != http.StatusServiceUnavailable || w.contentType == "text/event-stream" {
				t.Fatalf("stream over cap: %d %s", w.code, w.body)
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
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer secret")
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			stream := bufio.NewReader(resp.Body)
			if line, err := stream.ReadString('\n'); err != nil || line != ": ok\n" {
				t.Fatalf("stream start = %q, %v", line, err)
			}

			// The second identical record is delivered as a Count update of the first.
			log := slog.New(journal.NewHandler(slog.NewTextHandler(io.Discard, nil), d.journals[journal.System]))
			log.Warn("before"+tt.sep+"after", "id", "x"+tt.sep+"y")
			log.Warn("before"+tt.sep+"after", "id", "x"+tt.sep+"y")
			live := []journal.Entry{readStreamEntry(t, stream), readStreamEntry(t, stream)}

			rec := do(t, h, http.MethodGet, "/api/journal/system", "", "secret", lan)
			var history journal.Page
			if err := json.Unmarshal(rec.Body.Bytes(), &history); err != nil || len(history.Entries) != 1 {
				t.Fatalf("history = %s, %v", rec.Body, err)
			}
			const want = "before\uFFFDafter id=x\uFFFDy"
			if history.Entries[0].Message != want {
				t.Fatalf("history message = %q, want %q", history.Entries[0].Message, want)
			}
			for i, e := range live {
				if e.Message != want {
					t.Fatalf("live entry %d message = %q, want %q", i, e.Message, want)
				}
			}
			if live[1].ID != live[0].ID || live[1].Count != 2 {
				t.Fatalf("repeat was not a count update: %+v", live)
			}
			if copied := journal.Format(journal.System, live[1]); strings.ContainsAny(copied, "\r\n\u2028\u2029") {
				t.Fatalf("updated row copies across lines: %q", copied)
			}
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
		if rec := do(t, h, http.MethodGet, path, "", "", lan); rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauthorized %s: %d", path, rec.Code)
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.RemoteAddr = lan
		h.ServeHTTP(w, r)
	}))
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
	stream := bufio.NewReader(resp.Body)
	if line, err := stream.ReadString('\n'); resp.StatusCode != http.StatusOK || err != nil || line != ": ok\n" {
		t.Fatalf("stream start = status %d, %q, %v", resp.StatusCode, line, err)
	}

	system := d.journals[journal.System]
	system.AddConnectionError(netip.MustParseAddr(source), native)
	system.Add(journal.Entry{Source: "sing-box", Level: "ERROR", Message: native})
	live, original := readStreamEntry(t, stream), readStreamEntry(t, stream)
	if live.Message != want || original.Message != native {
		t.Fatalf("system SSE = %q and %q, want private diagnostic and unchanged native row", live.Message, original.Message)
	}

	// Match a fragment spanning the browser's displayed source and error.
	const path = "/api/journal/system?q=2001:DB8::78%3A+connection%3A&source=sing-box"
	for _, filter := range []struct {
		level string
		rows  int
	}{{"ERROR", 1}, {"WARN", 0}} {
		w := do(t, h, http.MethodGet, path+"&level="+filter.level, "", "secret", lan)
		var page journal.Page
		if err := json.Unmarshal(w.Body.Bytes(), &page); w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || err != nil || len(page.Entries) != filter.rows {
			t.Fatalf("filtered system page: %d %s (%v)", w.Code, w.Body, err)
		}
		if filter.rows == 1 && (page.Entries[0].ID != live.ID || page.Entries[0].Message != want || page.Entries[0].Client != "") {
			t.Fatalf("history did not return the same message-only diagnostic: %+v", page.Entries[0])
		}
	}

	w := do(t, h, http.MethodGet, "/api/journal/system/export", "", "secret", lan)
	if body := w.Body.String(); w.Code != http.StatusOK || strings.Count(body, native) != 1 || strings.Contains(body, source) {
		t.Fatalf("system export did not retain only the native row: %d %s", w.Code, body)
	}
}

// readStreamEntry decodes the next server-sent journal entry, skipping comments.
func readStreamEntry(t *testing.T, r *bufio.Reader) journal.Entry {
	t.Helper()
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("read stream: %v", err)
		}
		data, ok := strings.CutPrefix(line, "data: ")
		if !ok {
			continue
		}
		var e struct {
			journal.Entry
			Name string `json:"client_name"`
		}
		if err := json.Unmarshal([]byte(data), &e); err != nil {
			t.Fatalf("decode %q: %v", data, err)
		}
		e.Entry.ClientName = e.Name
		return e.Entry
	}
}
