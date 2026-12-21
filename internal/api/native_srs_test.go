package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/domain/resourceexchange"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const nativeSRSPath = "/api/native-rule-sets"

// Model just the staging store boundary; the daemon owns validation and activation.
type fakeNativeSRS struct {
	*fakeDaemon
	dir      string
	statuses []daemon.NativeSRSStatus
	fetchURL string
	err      error
}

func (d *fakeNativeSRS) StageNativeSRS(_ context.Context, data []byte) (string, error) {
	if d.err != nil {
		return "", d.err
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	return digest, os.WriteFile(filepath.Join(d.dir, digest), data, 0o600)
}

func (d *fakeNativeSRS) FetchNativeSRS(ctx context.Context, url string) (string, error) {
	d.fetchURL = url
	return d.StageNativeSRS(ctx, []byte("remote rule set"))
}

func (d *fakeNativeSRS) NativeSRSStatuses() []daemon.NativeSRSStatus { return d.statuses }

func (d *fakeNativeSRS) RefreshNativeSRS(_ context.Context, id string) error {
	for _, status := range d.statuses {
		if status.ID == id {
			return d.err
		}
	}
	return daemon.ErrNativeSRSUnknown
}

func (d *fakeNativeSRS) OpenNativeSRS(digest string) (*os.File, error) {
	if d.err != nil {
		return nil, d.err
	}
	f, err := os.Open(filepath.Join(d.dir, digest))
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: %w", daemon.ErrNativeSRSMissing, err)
	}
	return f, err
}

func (d *fakeNativeSRS) Apply(ctx context.Context, cfg *model.Config) error {
	for _, source := range cfg.NativeRuleSets {
		file, err := d.OpenNativeSRS(source.Digest)
		if err != nil {
			return err
		}
		file.Close()
	}
	return d.fakeDaemon.Apply(ctx, cfg)
}

func nativeSRSTestServer(t *testing.T) (*Server, *fakeNativeSRS) {
	s, base := newServer()
	d := &fakeNativeSRS{fakeDaemon: base, dir: t.TempDir()}
	s.D = d
	return s, d
}

func TestNativeSRSManagementAuth(t *testing.T) {
	s, d := nativeSRSTestServer(t)
	d.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
	h := s.Handler()
	for _, route := range []struct{ method, path string }{
		{"POST", nativeSRSPath + "/stage"},
		{"POST", nativeSRSPath + "/remote/refresh"},
		{"GET", nativeSRSPath + "/blob/" + strings.Repeat("a", 64)},
	} {
		w := do(t, h, route.method, route.path, "", "", lan)
		got := decodeResourceResponse[map[string]string](t, w, http.StatusForbidden)
		require.Equal(t, "panel_token_required", got["code"], "%s %s: %+v", route.method, route.path, got)
		w = do(t, h, route.method, route.path, "", "", "192.168.8.88:5000")
		decodeResourceResponse[map[string]string](t, w, http.StatusUnauthorized)
	}
	gotStatus := do(t, h, "GET", nativeSRSPath, "", "", lan)
	require.Equal(t, http.StatusOK, gotStatus.Code, "trusted-network status: %s", gotStatus.Body)
	require.Equal(t, "[]", strings.TrimSpace(gotStatus.Body.String()), "trusted-network status")

	cookie := loginPanelSession(t, h, routerOrigin)
	for _, origin := range []string{"https://cross-origin.example", routerTLSOrigin} {
		body := &resourceUnreadBody{}
		r := httptest.NewRequest("POST", routerOrigin+nativeSRSPath+"/stage", body)
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/octet-stream")
		r.AddCookie(cookie)
		decodeResourceResponse[map[string]string](t, servePanelRequest(h, r), http.StatusForbidden)
		require.False(t, body.read, "cross-origin request read its upload")
	}
	r := httptest.NewRequest("POST", routerOrigin+nativeSRSPath+"/remote/refresh", nil)
	r.AddCookie(cookie)
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	decodeResourceResponse[map[string]string](t, servePanelRequest(h, r), http.StatusForbidden)

	r = httptest.NewRequest("POST", routerOrigin+nativeSRSPath+"/stage", strings.NewReader("file"))
	r.Header.Set("Content-Type", "application/octet-stream")
	r.Header.Set("Origin", routerOrigin)
	r.AddCookie(cookie)
	sessionStage := decodeResourceResponse[map[string]string](t, servePanelRequest(h, r), http.StatusOK)
	require.Equal(t, fmt.Sprintf("%x", sha256.Sum256([]byte("file"))), sessionStage["digest"], "session stage returned %+v", sessionStage)
}

func TestNativeSRSYAMLAndBinaryRestore(t *testing.T) {
	s, original := nativeSRSTestServer(t)
	h := s.Handler()
	data := []byte{'S', 'R', 'S', 3, 0xff, 0, '\n'}
	stage := resourceResponse[map[string]string](t, h, resourceRequest(nativeSRSPath+"/stage", "application/octet-stream", bytes.NewReader(data), s.Token), http.StatusOK)
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	require.Equal(t, digest, stage["digest"], "stage should return the digest without applying: %+v", stage)
	require.Empty(t, original.cfg.NativeRuleSets, "stage should return the digest without applying: %+v", stage)
	const id = "private-source"
	const url = "https://example.com/raw/rules.srs?private-query-token=example"
	source := model.NativeRuleSet{ID: id, Name: "Private list", Digest: digest, URL: url}
	cfg := original.cfg.Clone()
	cfg.NativeRuleSets = []model.NativeRuleSet{source}
	cfg.Groups = []model.Group{{Name: "Routing", Target: model.TargetDirect, NativeRuleSets: []string{id}}}
	draft, err := json.Marshal(cfg)
	require.NoError(t, err)
	applied := do(t, h, "PUT", "/api/config", string(draft), s.Token, lan)
	require.Equal(t, http.StatusOK, applied.Code, "apply staged file: %s", applied.Body)

	yaml := do(t, h, "GET", "/api/config/yaml", "", s.Token, lan)
	redacted := do(t, h, "GET", "/api/config/yaml?redacted=1", "", s.Token, lan)
	require.Equal(t, http.StatusOK, redacted.Code, "redacted backup: %s", redacted.Body)
	require.NotContains(t, redacted.Body.String(), "native_rule_sets", "redacted backup exposed source or group reference")
	require.NotContains(t, redacted.Body.String(), digest, "redacted backup exposed source or group reference")
	require.NotContains(t, redacted.Body.String(), "private-query-token", "redacted backup exposed source or group reference")
	path := nativeSRSPath + "/blob/" + digest
	// A separate clean router must be able to preview the metadata before its matching blob is staged.
	clean, restored := nativeSRSTestServer(t)
	cleanHandler := clean.Handler()
	imported := previewYAMLBackup(t, cleanHandler, yaml, clean.Token)
	require.Equal(t, []model.NativeRuleSet{source}, imported.NativeRuleSets, "preview lost metadata: %+v", imported)
	require.Len(t, imported.Groups, 1, "preview lost group ref: %+v", imported)
	require.Equal(t, []string{id}, imported.Groups[0].NativeRuleSets, "preview lost group ref: %+v", imported)
	draft, err = json.Marshal(imported)
	require.NoError(t, err)
	missing := do(t, cleanHandler, "PUT", "/api/config", string(draft), clean.Token, lan)
	require.Equal(t, http.StatusUnprocessableEntity, missing.Code, "missing blob must not apply: %s", missing.Body)
	require.NotContains(t, missing.Body.String(), restored.dir, "missing blob must not expose the storage path")
	require.Contains(t, missing.Body.String(), "upload or fetch it again", "missing blob error")
	require.Empty(t, restored.cfg.NativeRuleSets, "missing blob must not apply")
	backup := do(t, h, "GET", path, "", s.Token, lan)
	require.Equal(t, http.StatusOK, backup.Code, "binary backup headers %v", backup.Header())
	require.Equal(t, data, backup.Body.Bytes(), "binary backup payload")
	require.Equal(t, "application/octet-stream", backup.Header().Get("Content-Type"), "binary backup Content-Type")
	require.Equal(t, "no-store", backup.Header().Get("Cache-Control"), "binary backup Cache-Control")
	require.Equal(t, `attachment; filename="`+digest+`.srs"`, backup.Header().Get("Content-Disposition"), "binary backup Content-Disposition")
	staged := resourceResponse[map[string]string](t, cleanHandler, resourceRequest(nativeSRSPath+"/stage", "application/octet-stream", bytes.NewReader(backup.Body.Bytes()), clean.Token), http.StatusOK)
	require.Equal(t, digest, staged["digest"], "restored file digest = %+v", staged)
	restoredPut := do(t, cleanHandler, "PUT", "/api/config", string(draft), clean.Token, lan)
	require.Equal(t, http.StatusOK, restoredPut.Code, "apply restored file: %s", restoredPut.Body)
	require.Equal(t, []model.NativeRuleSet{source}, restored.cfg.NativeRuleSets, "apply restored file")
}

func TestNativeSRSURLRefreshAndStatus(t *testing.T) {
	s, d := nativeSRSTestServer(t)
	h := s.Handler()
	const sourceURL = "https://example.com/raw/rules.srs?private-query-token=example"
	r := resourceRequest(nativeSRSPath+"/stage", "application/json; charset=utf-8", strings.NewReader(`{"url":"`+sourceURL+`"}`), s.Token)
	got := resourceResponse[map[string]string](t, h, r, http.StatusOK)
	require.Equal(t, fmt.Sprintf("%x", sha256.Sum256([]byte("remote rule set"))), got["digest"], "URL staging response = %+v", got)
	require.Equal(t, sourceURL, d.fetchURL)
	require.Zero(t, d.applyCalls)

	d.statuses = []daemon.NativeSRSStatus{
		{ID: "remote", ActiveDigest: got["digest"], ActiveRuleCount: 7, PendingDigest: strings.Repeat("a", 64), CheckedAt: 1710000000, ActiveAt: 1709999999},
		{ID: "inactive"},
	}
	const refresh = nativeSRSPath + "/remote/refresh"
	d.err = fmt.Errorf("%w: /private/storage/config.yaml", daemon.ErrConfigNotSaved)
	w := do(t, h, "POST", refresh, "", s.Token, lan)
	require.Equal(t, http.StatusNoContent, w.Code, "active but unsaved refresh: %s", w.Body)
	require.Empty(t, w.Body.Bytes(), "active but unsaved refresh")
	d.err = nil
	w = do(t, h, "POST", refresh, "", s.Token, lan)
	require.Equal(t, http.StatusNoContent, w.Code, "pending refresh: %s", w.Body)
	require.Empty(t, w.Body.Bytes(), "pending refresh")
	d.err = fmt.Errorf("%w: /private/storage/config.yaml", daemon.ErrNativeSRSActivationBlocked)
	blocked := decodeResourceResponse[map[string]string](t, do(t, h, "POST", refresh, "", s.Token, lan), http.StatusConflict)
	require.Equal(t, daemon.ErrNativeSRSActivationBlocked.Error(), blocked["error"], "blocked refresh response = %+v", blocked)
	d.err = nil
	status := decodeResourceResponse[[]map[string]any](t, do(t, h, "GET", nativeSRSPath, "", s.Token, lan), http.StatusOK)
	require.Equal(t, []map[string]any{
		{
			"id":                "remote",
			"active_digest":     got["digest"],
			"active_rule_count": float64(7),
			"pending_digest":    strings.Repeat("a", 64),
			"checked_at":        float64(1710000000),
			"active_at":         float64(1709999999),
		},
		{"id": "inactive"},
	}, status, "status wire shape")
	decodeResourceResponse[map[string]string](t, do(t, h, "POST", refresh, `{}`, s.Token, lan), http.StatusBadRequest)
	decodeResourceResponse[map[string]string](t, do(t, h, "POST", nativeSRSPath+"/staged-only/refresh", "", s.Token, lan), http.StatusNotFound)
}

func TestNativeSRSBodyLimitsAndDiagnostics(t *testing.T) {
	s, d := nativeSRSTestServer(t)
	h := s.Handler()
	stage := nativeSRSPath + "/stage"
	body := &resourceUnreadBody{}
	r := resourceRequest(stage, "application/octet-stream", body, s.Token)
	r.ContentLength = resourceexchange.MaxNativeSRSBytes + 1
	resourceError(t, h, r, http.StatusRequestEntityTooLarge)
	require.False(t, body.read, "advertised oversized upload was read")
	oversized := io.MultiReader(strings.NewReader(strings.Repeat("x", resourceexchange.MaxNativeSRSBytes)), strings.NewReader("x"))
	resourceError(t, h, resourceRequest(stage, "application/octet-stream", oversized, s.Token), http.StatusRequestEntityTooLarge)
	trailing := io.MultiReader(strings.NewReader(`{"url":"https://example.com/file.srs"}`), strings.NewReader(strings.Repeat(" ", 8<<10)))
	resourceError(t, h, resourceRequest(stage, "application/json", trailing, s.Token), http.StatusRequestEntityTooLarge)
	resourceError(t, h, resourceRequest(stage, "application/json", strings.NewReader(`{"url":"https://example.com/file.srs","unexpected":true}`), s.Token), http.StatusBadRequest)
	resourceError(t, h, resourceRequest(stage, "text/plain", strings.NewReader("file"), s.Token), http.StatusUnsupportedMediaType)

	const hint = "native SRS download returned HTML; use a raw HTTPS URL for the .srs file"
	const secret = "/private/storage/token"
	for _, tc := range []struct {
		err    error
		status int
		want   string
	}{
		{daemon.NativeSRSDiagnostic(hint), http.StatusUnprocessableEntity, hint},
		{daemon.ErrNativeSRSBusy, http.StatusConflict, daemon.ErrNativeSRSBusy.Error()},
		{&os.PathError{Op: "open", Path: secret, Err: os.ErrPermission}, http.StatusInternalServerError, "could not stage native SRS file"},
	} {
		d.err = fmt.Errorf("%s: %w", secret, tc.err)
		response := resourceResponse[map[string]string](t, h, resourceRequest(stage, "application/json", strings.NewReader(`{"url":"https://example.com/secret"}`), s.Token), tc.status)
		require.Equal(t, tc.want, response["error"], "error response = %+v", response)
	}
	d.err = &os.PathError{Op: "open", Path: secret, Err: os.ErrPermission}
	digest := strings.Repeat("a", 64)
	blob := nativeSRSPath + "/blob/" + digest
	backupErr := decodeResourceResponse[map[string]string](t, do(t, h, "GET", blob, "", s.Token, lan), http.StatusInternalServerError)
	require.Equal(t, "could not read native SRS backup", backupErr["error"], "unsafe backup error: %+v", backupErr)
	d.err = nil
	decodeResourceResponse[map[string]string](t, do(t, h, "GET", blob, "", s.Token, lan), http.StatusNotFound)
	file, err := os.Create(filepath.Join(d.dir, digest))
	require.NoError(t, err)
	require.NoError(t, errors.Join(file.Truncate(resourceexchange.MaxNativeSRSBytes+1), file.Close()))
	decodeResourceResponse[map[string]string](t, do(t, h, "GET", blob, "", s.Token, lan), http.StatusInternalServerError)
}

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
				require.NoError(t, os.Chmod(dir, 0o700))
				var f *os.File
				var err error
				if tc.file == "directory" {
					f, err = os.Open(dir)
				} else {
					f, err = os.CreateTemp(dir, "synthetic-blob-")
				}
				require.NoError(t, err)
				t.Cleanup(func() { _ = f.Close() })
				switch tc.file {
				case "closed":
					require.NoError(t, f.Close())
				case "regular":
					require.NoError(t, f.Truncate(tc.size))
					if tc.size == int64(len(payload)) {
						_, err := f.WriteAt([]byte(payload), 0)
						require.NoError(t, err)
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
						got := recover()
						assert.Same(t, http.ErrAbortHandler, got, "failed copy abort")
					}()
					downloadNativeSRS(backend, w, req)
				}()
				assert.Equal(t, 1, w.writes, "body writes")
			} else {
				downloadNativeSRS(backend, rec, req)
			}

			if tc.digest == digest {
				assert.Equal(t, []string{digest}, backend.digests, "opened digests")
			} else {
				assert.Empty(t, backend.digests, "invalid digest reached backend")
			}
			if backend.file != nil && tc.file != "closed" {
				_, err := backend.file.Stat()
				assert.ErrorIs(t, err, os.ErrClosed, "handler did not close its descriptor")
			}
			res := rec.Result()
			defer res.Body.Close()
			if tc.status != http.StatusOK {
				assertNativeSRSStageResponse(t, rec, tc.status, tc.value)
				assert.Empty(t, res.Header.Get("Content-Disposition"), "invalid backup committed attachment headers: %v", res.Header)
				assert.Empty(t, res.Header.Get("Content-Length"), "invalid backup committed attachment headers: %v", res.Header)
				return
			}
			assert.Equal(t, tc.status, res.StatusCode, "backup response status")
			assert.Equal(t, tc.value, rec.Body.String(), "backup response body")
			for key, want := range map[string]string{
				"Content-Type":           "application/octet-stream",
				"X-Content-Type-Options": "nosniff",
				"Content-Disposition":    `attachment; filename="` + digest + `.srs"`,
				"Content-Length":         tc.length,
				"Content-Range":          "",
			} {
				assert.Equal(t, want, res.Header.Get(key), "committed %s", key)
			}
		})
	}
}

func TestNativeSRSErrorContractRegression(t *testing.T) {
	const wrapper = "synthetic backend detail"
	const diagnostic = daemon.NativeSRSDiagnostic("invalid native SRS format")
	for _, tc := range []struct {
		name        string
		err         error
		withGeoSite bool
		status      int
		message     string
	}{
		{"unknown_before_missing", errors.Join(daemon.ErrNativeSRSMissing, daemon.ErrNativeSRSUnknown), false,
			http.StatusNotFound, "native SRS URL source no longer exists"},
		{"missing_before_busy", errors.Join(daemon.ErrNativeSRSBusy, daemon.ErrNativeSRSMissing), false,
			http.StatusNotFound, "native SRS file is missing or damaged; upload or fetch it again"},
		{"busy_before_activation_blocked", errors.Join(daemon.ErrNativeSRSActivationBlocked, daemon.ErrNativeSRSBusy), false,
			http.StatusConflict, "another native SRS operation is in progress"},
		{"activation_blocked_before_starting", errors.Join(daemon.ErrConfigStarting, daemon.ErrNativeSRSActivationBlocked), false,
			http.StatusConflict, "native SRS activation requires completed startup recovery"},
		{"starting_before_deadline", errors.Join(context.DeadlineExceeded, daemon.ErrConfigStarting), false,
			http.StatusServiceUnavailable, "daemon is still starting"},
		{"deadline_before_diagnostic", errors.Join(diagnostic, context.DeadlineExceeded), false,
			http.StatusGatewayTimeout, "native SRS operation timed out"},
		{"diagnostic_before_geosite", diagnostic, true, http.StatusUnprocessableEntity, "invalid native SRS format"},
		{"geosite_diagnostic", nil, true, http.StatusUnprocessableEntity, `GeoSite category "absent": missing or ambiguous in the database`},
		{"opaque_error", errors.New("unclassified backend failure"), false, http.StatusInternalServerError, "could not stage native SRS file"},
		{"canceled_error", context.Canceled, false, http.StatusInternalServerError, "could not stage native SRS file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			backendErr := tc.err
			if tc.withGeoSite {
				// GeoSiteList with one category (field 1) named "listed" (field 1).
				wire := strings.NewReader("\x0a\x08\x0a\x06listed")
				catalog, err := resourceexchange.ReadGeoSite(wire, wire.Size())
				require.NoError(t, err)
				_, err = catalog.Compile([]string{"absent"})
				var unavailable *resourceexchange.GeoSiteTagUnavailableError
				require.ErrorAs(t, err, &unavailable, "synthetic catalog did not produce the missing-category error")
				backendErr = errors.Join(err, backendErr)
			}

			backend := nativeSRSStageBackend{run: func(_ context.Context, _, _ string) (string, error) {
				return "", fmt.Errorf("%s: %w", wrapper, backendErr)
			}}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/native-rule-sets/stage", strings.NewReader("synthetic bytes"))
			req.Header.Set("Content-Type", "application/octet-stream")
			rec := httptest.NewRecorder()
			new(Server).stageNativeSRS(backend, rec, req)
			assertNativeSRSStageResponse(t, rec, tc.status, tc.message)
		})
	}
}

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
	require.Equal(t, status, w.Code, "stage response body %q", w.Body.String())
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got), "stage response body %q", w.Body.String())
	require.Equal(t, map[string]string{field: value}, got, "stage response body %q", w.Body.String())
}

func assertNativeSRSStageReusable(t *testing.T, s *Server) {
	t.Helper()
	calls := 0
	d := nativeSRSStageBackend{run: func(_ context.Context, mode, input string) (string, error) {
		calls++
		assert.Equal(t, "upload", mode, "next request mode")
		assert.Equal(t, "next", input, "next request input")
		return stageSRSDigest, nil
	}}
	w := httptest.NewRecorder()
	s.stageNativeSRS(d, w, nativeSRSStageRequest(t.Context(), stageSRSBinary, strings.NewReader("next")))
	assertNativeSRSStageResponse(t, w, http.StatusOK, stageSRSDigest)
	require.Equal(t, 1, calls, "next request backend calls")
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
				assert.Equal(t, tc.mode, mode, "dispatched mode")
				assert.True(t, input == tc.input, "dispatched %s with %d bytes, want %d bytes", mode, len(input), len(tc.input))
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
			require.Len(t, contexts, wantCalls, "backend calls")
			if wantCalls == 1 {
				require.Same(t, context.Canceled, contexts[0].Err(), "backend context not canceled on return")
			}
			assertNativeSRSStageReusable(t, s)
		})
	}

	t.Run("upload_read_failure", func(t *testing.T) {
		s := &Server{}
		r := nativeSRSStageRequest(t.Context(), stageSRSBinary, iotest.ErrReader(errors.New("synthetic read failure")))
		w := httptest.NewRecorder()
		d := nativeSRSStageBackend{run: func(context.Context, string, string) (string, error) {
			assert.Fail(t, "unreadable upload reached backend")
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
				assert.Fail(t, "staging owner did not exit after cleanup")
			}
		}()
		select {
		case c := <-entered:
			deadline, ok := c.Deadline()
			assert.True(t, ok, "backend deadline missing")
			assert.False(t, deadline.Before(start.Add(time.Minute)), "backend deadline = %v, want at least one minute from start", deadline)
			assert.False(t, deadline.After(time.Now().Add(time.Minute)), "backend deadline = %v, want at most one minute from now", deadline)
		case <-time.After(2 * time.Second):
			require.Fail(t, "staging owner did not reach backend")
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
				assert.Fail(t, "competing request reached backend while the owner was blocked")
				return stageSRSDigest, nil
			}}
			s.stageNativeSRS(rejected, w, r)
			assertNativeSRSStageResponse(t, w, attempt.status, attempt.value)
			require.False(t, body.read, "competing request %q (%d) read body", attempt.media, attempt.length)
			require.Equal(t, "close", w.Header().Get("Connection"), "competing request %q (%d) Connection header", attempt.media, attempt.length)
		}

		cancel()
		select {
		case <-done:
			assertNativeSRSStageResponse(t, w, http.StatusInternalServerError, stageSRSFailed)
		case <-time.After(2 * time.Second):
			require.Fail(t, "request cancellation did not reach staging owner")
		}
		assertNativeSRSStageReusable(t, s)
	})
}
