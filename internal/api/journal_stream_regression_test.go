package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/stretchr/testify/require"
)

// journalStreamProbe records the transport callbacks, without a net.Conn.
type journalStreamProbe struct {
	*httptest.ResponseRecorder
	mu         sync.Mutex
	calls      []string
	failAt     int
	afterWrite func(string)
}

func (w *journalStreamProbe) record(call string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.calls = append(w.calls, call)
	if len(w.calls) == w.failAt {
		return errors.New("synthetic transport failure")
	}
	return nil
}

func (w *journalStreamProbe) SetWriteDeadline(deadline time.Time) error {
	if deadline.IsZero() {
		return w.record("clear")
	}
	return w.record("deadline " + deadline.Sub(time.Now()).String())
}

func (w *journalStreamProbe) Write(p []byte) (int, error) {
	return w.WriteString(string(p))
}

func (w *journalStreamProbe) WriteString(s string) (int, error) {
	if err := w.record("write"); err != nil {
		return 0, err
	}
	w.mu.Lock()
	n, err := w.ResponseRecorder.WriteString(s)
	w.mu.Unlock()
	if w.afterWrite != nil {
		w.afterWrite(s)
	}
	return n, err
}

func (w *journalStreamProbe) FlushError() error {
	if err := w.record("flush"); err != nil {
		return err
	}
	w.mu.Lock()
	w.ResponseRecorder.Flush()
	w.mu.Unlock()
	return nil
}

// A fake-clock wake does not itself synchronize the recorder with the test.
func (w *journalStreamProbe) body() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.Body.String()
}

type journalStreamAccess struct {
	*fakeDaemon
	probe   *journalStreamProbe
	revoked atomic.Bool
}

func (d *journalStreamAccess) NoTokenFrom() []netip.Prefix {
	_ = d.probe.record("authorize")
	if !d.revoked.Load() {
		return []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	}
	return nil
}

func startJournalStreamRegression(t *testing.T, h http.Handler, kind string, w http.ResponseWriter, bearer bool) (context.CancelFunc, <-chan struct{}) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://localhost/api/journal/"+kind+"/stream", nil)
	r.RemoteAddr = "127.0.0.1:1234"
	if bearer {
		r.Header.Set("Authorization", "Bearer secret")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeHTTP(w, r)
	}()
	synctest.Wait()
	return cancel, done
}

func assertJournalStreamDone(t *testing.T, done <-chan struct{}, want bool) {
	t.Helper()
	select {
	case <-done:
		require.True(t, want, "journal stream closed unexpectedly")
	default:
		require.False(t, want, "journal stream did not return")
	}
}

func assertJournalStreamCalls(t *testing.T, w *journalStreamProbe, want ...string) {
	t.Helper()
	w.mu.Lock()
	got := w.calls
	w.calls = nil
	w.mu.Unlock()
	if len(want) == 0 {
		require.Empty(t, got, "transport callbacks")
		return
	}
	require.Equal(t, want, got, "transport callbacks")
}

func TestJournalStreamRegressionFormat(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, d := newServer()
		w := &journalStreamProbe{ResponseRecorder: httptest.NewRecorder()}
		s.D = &journalStreamAccess{fakeDaemon: d, probe: w}
		j := d.journals[journal.Routes]
		j.Add(journal.Entry{Message: "history is not replayed"})
		stamp := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
		writes := 0
		w.afterWrite = func(string) {
			writes++
			switch writes {
			case 1: // The journal must be subscribed before the greeting.
				j.Add(journal.Entry{Time: stamp, Rule: "one\nline", ClientName: "fixture client"})
			case 2: // Visible in the buffer when the first event finishes writing.
				j.Add(journal.Entry{Time: stamp, Rule: "two"})
			case 3: // Not part of that snapshot; must get its own deadline and flush.
				j.Add(journal.Entry{Time: stamp, Rule: "three"})
			}
		}
		cancel, done := startJournalStreamRegression(t, s.Handler(), "routes", w, false)
		assertJournalStreamDone(t, done, false)
		assertJournalStreamCalls(t, w,
			"authorize", "deadline 5s", "write", "flush", "clear",
			"deadline 5s", "authorize", "write", "write", "flush", "clear",
			"deadline 5s", "authorize", "write", "flush", "clear",
		)
		require.Equal(t, http.StatusOK, w.Code, "SSE response headers: %v", w.Header())
		require.Equal(t, "text/event-stream", w.Header().Get("Content-Type"))
		require.Equal(t, "no-cache, no-store", w.Header().Get("Cache-Control"))
		require.Equal(t, "no", w.Header().Get("X-Accel-Buffering"))
		body := w.body()
		gen := j.Generation()
		frames := strings.Split(body, "\n\n")
		require.Len(t, frames, 5, "SSE framing = %q", body)
		require.Equal(t, ": ok", frames[0], "SSE framing = %q", body)
		require.Empty(t, frames[4], "SSE framing = %q", body)
		want := []map[string]any{
			{"generation": gen, "id": float64(2), "time": "2026-01-02T03:04:05Z", "rule": "one\nline", "client_name": "fixture client"},
			{"generation": gen, "id": float64(3), "time": "2026-01-02T03:04:05Z", "rule": "two"},
			{"generation": gen, "id": float64(4), "time": "2026-01-02T03:04:05Z", "rule": "three"},
		}
		for i, frame := range frames[1:4] {
			lines := strings.Split(frame, "\n")
			require.Len(t, lines, 2, "event %d must be one data line with the current SSE ID: %q", i, frame)
			require.Equal(t, "id: "+gen, lines[0], "event %d must be one data line with the current SSE ID: %q", i, frame)
			data, ok := strings.CutPrefix(lines[1], "data: ")
			require.True(t, ok, "event %d missing data prefix: %q", i, frame)
			var fields map[string]any
			require.NoError(t, json.Unmarshal([]byte(data), &fields), "event %d = %q", i, data)
			require.Equal(t, want[i], fields, "event %d = %q", i, data)
		}

		time.Sleep(19 * time.Second)
		synctest.Wait()
		assertJournalStreamCalls(t, w)
		time.Sleep(time.Second)
		synctest.Wait()
		assertJournalStreamCalls(t, w, "deadline 5s", "authorize", "write", "flush", "clear")
		require.Equal(t, body+": ping\n\n", w.body(), "heartbeat framing")

		cancel()
		synctest.Wait()
		assertJournalStreamDone(t, done, true)
		assertJournalStreamCalls(t, w, "deadline 5s")
		j.Add(journal.Entry{Message: "after cancellation"})
		time.Sleep(20 * time.Second)
		synctest.Wait()
		assertJournalStreamCalls(t, w)
		require.Equal(t, body+": ping\n\n", w.body(), "response changed after cancellation")
	})
}

func TestJournalStreamRegressionAuthorization(t *testing.T) {
	for _, wake := range []string{"entry", "heartbeat"} {
		t.Run(wake, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, d := newServer()
				w := &journalStreamProbe{ResponseRecorder: httptest.NewRecorder()}
				access := &journalStreamAccess{fakeDaemon: d, probe: w}
				s.D = access
				_, done := startJournalStreamRegression(t, s.Handler(), "system", w, false)
				assertJournalStreamDone(t, done, false)
				assertJournalStreamCalls(t, w, "authorize", "deadline 5s", "write", "flush", "clear")

				access.revoked.Store(true)
				if wake == "entry" {
					d.journals[journal.System].Add(journal.Entry{Message: "must not be delivered"})
				} else {
					time.Sleep(20 * time.Second)
				}
				synctest.Wait()
				assertJournalStreamDone(t, done, true)
				assertJournalStreamCalls(t, w, "deadline 5s", "authorize")
				require.Equal(t, ": ok\n\n", w.body(), "authorization loss sent unexpected data")
			})
		})
	}
}

func TestJournalStreamRegressionFailure(t *testing.T) {
	open := []string{"deadline 5s", "write", "flush", "clear"}
	for _, tc := range []struct {
		name, wake string
		failAt     int
		wantCalls  []string
	}{
		{"initial deadline", "", 1, []string{"deadline 5s", "write"}}, // JSON error response.
		{"greeting write", "", 2, open[:2]},
		{"greeting flush", "", 3, open[:3]},
		{"greeting clear", "", 4, open},
		{"entry deadline", "entry", 5, append(slices.Clone(open), "deadline 5s")},
		{"entry write", "entry", 6, append(slices.Clone(open), open[:2]...)},
		{"batch write", "batch", 7, append(slices.Clone(open), "deadline 5s", "write", "write")},
		{"entry flush", "entry", 7, append(slices.Clone(open), open[:3]...)},
		{"entry clear", "entry", 8, append(slices.Clone(open), open...)},
		{"heartbeat deadline", "heartbeat", 5, append(slices.Clone(open), "deadline 5s")},
		{"heartbeat write", "heartbeat", 6, append(slices.Clone(open), open[:2]...)},
		{"heartbeat flush", "heartbeat", 7, append(slices.Clone(open), open[:3]...)},
		{"heartbeat clear", "heartbeat", 8, append(slices.Clone(open), open...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, d := newServer()
				h := s.Handler()
				for range 7 {
					w := &journalStreamProbe{ResponseRecorder: httptest.NewRecorder()}
					_, done := startJournalStreamRegression(t, h, "audit", w, true)
					assertJournalStreamDone(t, done, false)
				}

				w := &journalStreamProbe{ResponseRecorder: httptest.NewRecorder(), failAt: tc.failAt}
				j := d.journals[journal.System]
				if tc.wake == "batch" {
					w.afterWrite = func(frame string) {
						if strings.Contains(frame, `"message":"first fixture"`) {
							j.Add(journal.Entry{Message: "queued fixture"})
						}
					}
				}
				cancel, done := startJournalStreamRegression(t, h, "system", w, true)
				defer func() {
					if !t.Failed() {
						return
					}
					cancel()
					synctest.Wait()
					select {
					case <-done:
						return
					default:
					}
					// Release a stream stuck reading one extra batch entry.
					j.Add(journal.Entry{Message: "release blocked test stream"})
					synctest.Wait()
					assertJournalStreamDone(t, done, true)
				}()
				switch tc.wake {
				case "entry", "batch":
					j.Add(journal.Entry{Message: "first fixture"})
				case "heartbeat":
					time.Sleep(20 * time.Second)
				}
				synctest.Wait()
				assertJournalStreamDone(t, done, true)
				assertJournalStreamCalls(t, w, tc.wantCalls...)
				if tc.failAt == 1 {
					require.Equal(t, http.StatusInternalServerError, w.Code, "unsupported deadline response = %q", w.body())
					require.Equal(t, "{\"error\":\"streaming not supported\"}\n", w.body(), "unsupported deadline response")
				}
				if tc.wake == "batch" {
					require.Contains(t, w.body(), "first fixture", "failed batch exposed unexpected data")
					require.NotContains(t, w.body(), "queued fixture", "failed batch exposed unexpected data")
				}

				// With seven other streams alive, the failed request must release exactly one slot.
				reopened := &journalStreamProbe{ResponseRecorder: httptest.NewRecorder()}
				_, nextDone := startJournalStreamRegression(t, h, "routes", reopened, true)
				assertJournalStreamDone(t, nextDone, false)
				require.Equal(t, http.StatusOK, reopened.Code, "failed stream did not free its admission slot: %q", reopened.body())
				require.Equal(t, ": ok\n\n", reopened.body(), "failed stream did not free its admission slot")
				refused := &journalStreamProbe{ResponseRecorder: httptest.NewRecorder()}
				_, rejectedDone := startJournalStreamRegression(t, h, "system", refused, true)
				assertJournalStreamDone(t, rejectedDone, true)
				require.Equal(t, http.StatusServiceUnavailable, refused.Code, "ninth stream response = %q", refused.body())
				require.Equal(t, "{\"error\":\"too many journal streams\"}\n", refused.body(), "ninth stream response")
				assertJournalStreamCalls(t, refused, "write")
			})
		})
	}
}
