package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
)

type nativeSRSBackupBackend struct {
	nativeSRSDaemon
	digests []string
	file    *os.File
	err     error
}

func (d *nativeSRSBackupBackend) OpenNativeSRS(digest string) (*os.File, error) {
	d.digests = append(d.digests, digest)
	return d.file, d.err
}

type nativeSRSBrokenBackupWriter struct {
	*httptest.ResponseRecorder
	writes int
}

func (w *nativeSRSBrokenBackupWriter) Write([]byte) (int, error) {
	w.writes++
	return 0, errors.New("synthetic response write failure")
}

func TestNativeSRSDownloadContractRegression(t *testing.T) {
	const (
		digest  = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		payload = "SRS\x03\x00\xff\n"
		limit   = 1048576
		missing = "native SRS file is missing or damaged; upload or fetch it again"
		failed  = "could not read native SRS backup"
	)
	for _, tc := range []struct {
		name, digest, method string
		file                 string
		size                 int64
		openErr              error
		abort                bool
		status               int
		value, length        string
	}{
		{name: "short_digest", digest: digest[:63], status: http.StatusNotFound, value: missing},
		{name: "long_digest", digest: digest + "a", status: http.StatusNotFound, value: missing},
		{name: "uppercase_digest", digest: strings.ToUpper(digest), status: http.StatusNotFound, value: missing},
		{name: "non_hex_digest", digest: digest[:32] + "g" + digest[33:], status: http.StatusNotFound, value: missing},
		{name: "backend_missing", digest: digest, openErr: fmt.Errorf("synthetic backend detail: %w", daemon.ErrNativeSRSMissing),
			status: http.StatusNotFound, value: missing},
		{name: "backend_failure", digest: digest, openErr: errors.New("synthetic open failure"), status: http.StatusInternalServerError, value: failed},
		{name: "stat_failure", digest: digest, file: "closed", status: http.StatusInternalServerError, value: failed},
		{name: "directory", digest: digest, file: "directory", status: http.StatusInternalServerError, value: failed},
		{name: "empty_file", digest: digest, file: "regular", status: http.StatusInternalServerError, value: failed},
		{name: "above_limit", digest: digest, file: "regular", size: limit + 1, status: http.StatusInternalServerError, value: failed},
		{name: "get_ignores_range", digest: digest, file: "regular", size: int64(len(payload)), status: http.StatusOK, value: payload, length: "7"},
		{name: "head_at_smallest_positive_size", digest: digest, method: http.MethodHead, file: "regular", size: 1, status: http.StatusOK, length: "1"},
		{name: "head_at_limit", digest: digest, method: http.MethodHead, file: "regular", size: limit, status: http.StatusOK, length: "1048576"},
		{name: "body_write_failure_aborts", digest: digest, file: "regular", size: int64(len(payload)), abort: true, status: http.StatusOK, length: "7"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			backend := &nativeSRSBackupBackend{err: tc.openErr}
			if tc.file != "" {
				dir := t.TempDir()
				if err := os.Chmod(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				var f *os.File
				var err error
				if tc.file == "directory" {
					f, err = os.Open(dir)
				} else {
					f, err = os.CreateTemp(dir, "synthetic-blob-")
				}
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = f.Close() })
				if tc.file == "closed" {
					if err := f.Close(); err != nil {
						t.Fatal(err)
					}
				} else if tc.file == "regular" {
					if err := f.Truncate(tc.size); err != nil {
						t.Fatal(err)
					}
					if tc.size == int64(len(payload)) {
						if _, err := f.WriteAt([]byte(payload), 0); err != nil {
							t.Fatal(err)
						}
					}
				}
				backend.file = f
			}

			method := tc.method
			if method == "" {
				method = http.MethodGet
			}
			req := httptest.NewRequestWithContext(t.Context(), method, "/api/native-rule-sets/blob/synthetic", nil)
			req.SetPathValue("digest", tc.digest)
			req.Header.Set("Range", "bytes=1-2")
			rec := httptest.NewRecorder()
			if tc.abort {
				w := &nativeSRSBrokenBackupWriter{ResponseRecorder: rec}
				func() {
					defer func() {
						if got := recover(); got != http.ErrAbortHandler {
							t.Errorf("failed copy abort = %v, want http.ErrAbortHandler", got)
						}
					}()
					downloadNativeSRS(backend, w, req)
				}()
				if w.writes != 1 {
					t.Errorf("body writes = %d, want one failed write", w.writes)
				}
			} else {
				downloadNativeSRS(backend, rec, req)
			}

			if tc.digest == digest {
				if len(backend.digests) != 1 || backend.digests[0] != digest {
					t.Errorf("opened digests = %q, want one call with %q", backend.digests, digest)
				}
			} else if len(backend.digests) != 0 {
				t.Errorf("invalid digest reached backend: %q", backend.digests)
			}
			if backend.file != nil && tc.file != "closed" {
				if _, err := backend.file.Stat(); !errors.Is(err, os.ErrClosed) {
					t.Errorf("handler did not close its descriptor: Stat error = %v", err)
				}
			}
			res := rec.Result()
			defer res.Body.Close()
			if tc.status != http.StatusOK {
				assertNativeSRSStageResponse(t, rec, tc.status, tc.value)
				if res.Header.Get("Content-Disposition") != "" || res.Header.Get("Content-Length") != "" {
					t.Errorf("invalid backup committed attachment headers: %v", res.Header)
				}
				return
			}
			if res.StatusCode != tc.status || rec.Body.String() != tc.value {
				t.Errorf("backup response = %d (%d bytes), want %d (%d bytes)", res.StatusCode, rec.Body.Len(), tc.status, len(tc.value))
			}
			for key, want := range map[string]string{
				"Content-Type":           "application/octet-stream",
				"X-Content-Type-Options": "nosniff",
				"Content-Disposition":    `attachment; filename="` + digest + `.srs"`,
				"Content-Length":         tc.length,
				"Content-Range":          "",
			} {
				if got := res.Header.Get(key); got != want {
					t.Errorf("committed %s = %q, want %q", key, got, want)
				}
			}
		})
	}
}
