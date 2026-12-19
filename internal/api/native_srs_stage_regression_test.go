package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
)

// Only staging and fetching are available, and both are purely in-memory.
type nativeSRSStageBackend struct {
	nativeSRSDaemon
	run func(context.Context, string, string) (string, error)
}

func (d nativeSRSStageBackend) StageNativeSRS(ctx context.Context, data []byte) (string, error) {
	return d.run(ctx, "upload", string(data))
}

func (d nativeSRSStageBackend) FetchNativeSRS(ctx context.Context, url string) (string, error) {
	return d.run(ctx, "fetch", url)
}

type nativeSRSStageReader struct {
	io.Reader
	read bool
}

func (r *nativeSRSStageReader) Read(p []byte) (int, error) {
	r.read = true
	return r.Reader.Read(p)
}

const (
	stageSRSBinary    = "application/octet-stream"
	stageSRSJSON      = "application/json"
	stageSRSURL       = "https://example.invalid/rules.srs"
	stageSRSBody      = `{"url":"` + stageSRSURL + `"}`
	stageSRSDigest    = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	stageSRSLimit     = "resource request body is too large"
	stageSRSMedia     = "expected application/octet-stream or application/json"
	stageSRSJSONError = "expected a JSON object with a URL"
	stageSRSFailed    = "could not stage native SRS file"
)

func nativeSRSStageRequest(ctx context.Context, media string, body io.Reader) *http.Request {
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/native-rule-sets/stage", body)
	r.Header.Set("Content-Type", media)
	return r
}

func assertNativeSRSStageResponse(t *testing.T, w *httptest.ResponseRecorder, status int, value string) {
	t.Helper()
	field := "error"
	if status == http.StatusOK {
		field = "digest"
	}
	var got map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != status || len(got) != 1 || got[field] != value {
		t.Fatalf("stage response = %d %q (decode error: %v), want %d with only %s=%q", w.Code, w.Body.String(), err, status, field, value)
	}
}

func assertNativeSRSStageReusable(t *testing.T, s *Server) {
	t.Helper()
	calls := 0
	d := nativeSRSStageBackend{run: func(_ context.Context, mode, input string) (string, error) {
		calls++
		if mode != "upload" || input != "next" {
			t.Errorf("next request dispatched as %s %q", mode, input)
		}
		return stageSRSDigest, nil
	}}
	w := httptest.NewRecorder()
	s.stageNativeSRS(d, w, nativeSRSStageRequest(t.Context(), stageSRSBinary, strings.NewReader("next")))
	assertNativeSRSStageResponse(t, w, http.StatusOK, stageSRSDigest)
	if calls != 1 {
		t.Fatalf("next request reached backend %d times, want one", calls)
	}
}

func TestNativeSRSStageRegression(t *testing.T) {
	// Published request boundaries are independent of the handler's constants.
	const jsonCap, uploadCap = 8192, 1048576
	exactJSON := stageSRSBody + strings.Repeat(" ", jsonCap-len(stageSRSBody))
	exactUpload := strings.Repeat("\x00\xff", uploadCap/2)
	const badInput = "synthetic backend detail that must not reach the response"
	for _, tc := range []struct {
		name, media, body string
		unknownLength     bool
		mode, input       string
		backendErr        error
		status            int
		value             string
	}{
		{name: "upload_at_limit", media: stageSRSBinary, body: exactUpload, mode: "upload", input: exactUpload, status: http.StatusOK, value: stageSRSDigest},
		{name: "streamed_upload_over_limit", media: stageSRSBinary, body: exactUpload + "x", unknownLength: true, status: http.StatusRequestEntityTooLarge, value: stageSRSLimit},
		{name: "fetch_at_limit", media: stageSRSJSON + "; charset=utf-8", body: exactJSON, mode: "fetch", input: stageSRSURL, status: http.StatusOK, value: stageSRSDigest},
		{name: "streamed_json_over_limit", media: stageSRSJSON, body: exactJSON + " ", unknownLength: true, status: http.StatusRequestEntityTooLarge, value: stageSRSLimit},
		{name: "fetch_trims_url", media: stageSRSJSON, body: `{"url":" \t` + stageSRSURL + `\n "}`, mode: "fetch", input: stageSRSURL, status: http.StatusOK, value: stageSRSDigest},
		{name: "blank_url", media: stageSRSJSON, body: `{"url":" \t\n"}`, status: http.StatusBadRequest, value: "native SRS URL is required"},
		{name: "unknown_field", media: stageSRSJSON, body: `{"url":"` + stageSRSURL + `","extra":true}`, status: http.StatusBadRequest, value: stageSRSJSONError},
		{name: "second_json_value", media: stageSRSJSON, body: stageSRSBody + `{}`, status: http.StatusBadRequest, value: stageSRSJSONError},
		{name: "typed_diagnostic", media: stageSRSBinary, body: "invalid bytes", mode: "upload", input: "invalid bytes",
			backendErr: fmt.Errorf("%s: %w", badInput, daemon.NativeSRSDiagnostic("invalid native SRS format")), status: http.StatusUnprocessableEntity, value: "invalid native SRS format"},
		{name: "backend_conflict", media: stageSRSJSON, body: stageSRSBody, mode: "fetch", input: stageSRSURL,
			backendErr: fmt.Errorf("%s: %w", badInput, daemon.ErrNativeSRSBusy), status: http.StatusConflict, value: "another native SRS operation is in progress"},
		{name: "backend_timeout", media: stageSRSJSON, body: stageSRSBody, mode: "fetch", input: stageSRSURL,
			backendErr: fmt.Errorf("%s: %w", badInput, context.DeadlineExceeded), status: http.StatusGatewayTimeout, value: "native SRS operation timed out"},
		{name: "opaque_backend_error", media: stageSRSBinary, body: "synthetic bytes", mode: "upload", input: "synthetic bytes",
			backendErr: errors.New(badInput), status: http.StatusInternalServerError, value: stageSRSFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var contexts []context.Context
			d := nativeSRSStageBackend{run: func(ctx context.Context, mode, input string) (string, error) {
				contexts = append(contexts, ctx)
				if mode != tc.mode || input != tc.input {
					t.Errorf("dispatched %s with %d bytes (input matches: %t), want %s with %d bytes", mode, len(input), input == tc.input, tc.mode, len(tc.input))
				}
				return stageSRSDigest, tc.backendErr
			}}
			s := &Server{}
			r := nativeSRSStageRequest(t.Context(), tc.media, strings.NewReader(tc.body))
			if tc.unknownLength {
				r.ContentLength = -1
			}
			w := httptest.NewRecorder()
			s.stageNativeSRS(d, w, r)
			assertNativeSRSStageResponse(t, w, tc.status, tc.value)
			wantCalls := 0
			if tc.mode != "" {
				wantCalls = 1
			}
			if len(contexts) != wantCalls {
				t.Fatalf("backend calls = %d, want %d", len(contexts), wantCalls)
			}
			if wantCalls == 1 && contexts[0].Err() != context.Canceled {
				t.Fatalf("backend context not canceled on return: %v", contexts[0].Err())
			}
			assertNativeSRSStageReusable(t, s)
		})
	}

	t.Run("upload_read_failure", func(t *testing.T) {
		s := &Server{}
		r := nativeSRSStageRequest(t.Context(), stageSRSBinary, iotest.ErrReader(errors.New("synthetic read failure")))
		w := httptest.NewRecorder()
		d := nativeSRSStageBackend{run: func(context.Context, string, string) (string, error) {
			t.Error("unreadable upload reached backend")
			return stageSRSDigest, nil
		}}
		s.stageNativeSRS(d, w, r)
		assertNativeSRSStageResponse(t, w, http.StatusBadRequest, "could not read native SRS upload")
		assertNativeSRSStageReusable(t, s)
	})

	t.Run("owner_cancellation", func(t *testing.T) {
		s := &Server{}
		ctx, cancel := context.WithCancel(t.Context())
		entered := make(chan context.Context, 1)
		done, abort := make(chan struct{}), make(chan struct{})
		d := nativeSRSStageBackend{run: func(ctx context.Context, _, _ string) (string, error) {
			entered <- ctx
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-abort:
				return "", errors.New("test aborted")
			}
		}}
		w := httptest.NewRecorder()
		r := nativeSRSStageRequest(ctx, stageSRSBinary, strings.NewReader("owner"))
		start := time.Now()
		go func() {
			defer close(done)
			s.stageNativeSRS(d, w, r)
		}()
		defer func() {
			cancel()
			close(abort)
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Error("staging owner did not exit after cleanup")
			}
		}()
		select {
		case c := <-entered:
			deadline, ok := c.Deadline()
			if !ok || deadline.Before(start.Add(time.Minute)) || deadline.After(time.Now().Add(time.Minute)) {
				t.Errorf("backend deadline = %v (present: %t), want a one-minute bound", deadline, ok)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("staging owner did not reach backend")
		}

		for _, attempt := range []struct {
			media  string
			length int64
			status int
			value  string
		}{
			{stageSRSJSON + "; =", uploadCap + 1, http.StatusUnsupportedMediaType, stageSRSMedia},
			{"text/plain", uploadCap + 1, http.StatusUnsupportedMediaType, stageSRSMedia},
			{stageSRSJSON, jsonCap + 1, http.StatusRequestEntityTooLarge, stageSRSLimit},
			{stageSRSBinary, uploadCap + 1, http.StatusRequestEntityTooLarge, stageSRSLimit},
			{stageSRSJSON, -1, http.StatusServiceUnavailable, "another file conversion is in progress"},
			{stageSRSBinary, 1, http.StatusServiceUnavailable, "another file conversion is in progress"},
		} {
			body := &nativeSRSStageReader{Reader: strings.NewReader("x")}
			r := nativeSRSStageRequest(t.Context(), attempt.media, body)
			r.ContentLength = attempt.length
			w := httptest.NewRecorder()
			rejected := nativeSRSStageBackend{run: func(context.Context, string, string) (string, error) {
				t.Error("competing request reached backend while the owner was blocked")
				return stageSRSDigest, nil
			}}
			s.stageNativeSRS(rejected, w, r)
			assertNativeSRSStageResponse(t, w, attempt.status, attempt.value)
			if body.read || w.Header().Get("Connection") != "close" {
				t.Fatalf("competing request %q (%d): read=%t, Connection=%q, want unread/close", attempt.media, attempt.length, body.read, w.Header().Get("Connection"))
			}
		}

		cancel()
		select {
		case <-done:
			assertNativeSRSStageResponse(t, w, http.StatusInternalServerError, stageSRSFailed)
		case <-time.After(2 * time.Second):
			t.Fatal("request cancellation did not reach staging owner")
		}
		assertNativeSRSStageReusable(t, s)
	})
}
