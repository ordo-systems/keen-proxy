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

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/domain/resourceexchange"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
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
