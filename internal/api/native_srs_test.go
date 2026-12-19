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
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/domain/resourceexchange"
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
		if got := decodeResourceResponse[map[string]string](t, w, http.StatusForbidden); got["code"] != "panel_token_required" {
			t.Fatalf("%s %s: %+v", route.method, route.path, got)
		}
		w = do(t, h, route.method, route.path, "", "", "192.168.8.88:5000")
		decodeResourceResponse[map[string]string](t, w, http.StatusUnauthorized)
	}
	if got := do(t, h, "GET", nativeSRSPath, "", "", lan); got.Code != http.StatusOK || strings.TrimSpace(got.Body.String()) != "[]" {
		t.Fatalf("trusted-network status = %d %s", got.Code, got.Body)
	}

	cookie := loginPanelSession(t, h, routerOrigin)
	for _, origin := range []string{"https://cross-origin.example", routerTLSOrigin} {
		body := &resourceUnreadBody{}
		r := httptest.NewRequest("POST", routerOrigin+nativeSRSPath+"/stage", body)
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/octet-stream")
		r.AddCookie(cookie)
		decodeResourceResponse[map[string]string](t, servePanelRequest(h, r), http.StatusForbidden)
		if body.read {
			t.Fatal("cross-origin request read its upload")
		}
	}
	r := httptest.NewRequest("POST", routerOrigin+nativeSRSPath+"/remote/refresh", nil)
	r.AddCookie(cookie)
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	decodeResourceResponse[map[string]string](t, servePanelRequest(h, r), http.StatusForbidden)

	r = httptest.NewRequest("POST", routerOrigin+nativeSRSPath+"/stage", strings.NewReader("file"))
	r.Header.Set("Content-Type", "application/octet-stream")
	r.Header.Set("Origin", routerOrigin)
	r.AddCookie(cookie)
	if got := decodeResourceResponse[map[string]string](t, servePanelRequest(h, r), http.StatusOK); got["digest"] != fmt.Sprintf("%x", sha256.Sum256([]byte("file"))) {
		t.Fatalf("session stage returned %+v", got)
	}
}

func TestNativeSRSYAMLAndBinaryRestore(t *testing.T) {
	s, original := nativeSRSTestServer(t)
	h := s.Handler()
	data := []byte{'S', 'R', 'S', 3, 0xff, 0, '\n'}
	stage := resourceResponse[map[string]string](t, h, resourceRequest(nativeSRSPath+"/stage", "application/octet-stream", bytes.NewReader(data), s.Token), http.StatusOK)
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	if stage["digest"] != digest || len(original.cfg.NativeRuleSets) != 0 {
		t.Fatalf("stage should return the digest without applying: %+v", stage)
	}
	const id = "private-source"
	const url = "https://example.com/raw/rules.srs?private-query-token=example"
	source := model.NativeRuleSet{ID: id, Name: "Private list", Digest: digest, URL: url}
	cfg := original.cfg.Clone()
	cfg.NativeRuleSets = []model.NativeRuleSet{source}
	cfg.Groups = []model.Group{{Name: "Routing", Target: model.TargetDirect, NativeRuleSets: []string{id}}}
	draft, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got := do(t, h, "PUT", "/api/config", string(draft), s.Token, lan); got.Code != http.StatusOK {
		t.Fatalf("apply staged file: %d %s", got.Code, got.Body)
	}

	yaml := do(t, h, "GET", "/api/config/yaml", "", s.Token, lan)
	redacted := do(t, h, "GET", "/api/config/yaml?redacted=1", "", s.Token, lan)
	if redacted.Code != http.StatusOK || strings.Contains(redacted.Body.String(), "native_rule_sets") ||
		strings.Contains(redacted.Body.String(), digest) || strings.Contains(redacted.Body.String(), "private-query-token") {
		t.Fatalf("redacted backup exposed source or group reference: %d %s", redacted.Code, redacted.Body)
	}
	path := nativeSRSPath + "/blob/" + digest
	// A separate clean router must be able to preview the metadata before its matching blob is staged.
	clean, restored := nativeSRSTestServer(t)
	cleanHandler := clean.Handler()
	imported := previewYAMLBackup(t, cleanHandler, yaml, clean.Token)
	if !slices.Equal(imported.NativeRuleSets, []model.NativeRuleSet{source}) ||
		len(imported.Groups) != 1 || !slices.Equal(imported.Groups[0].NativeRuleSets, []string{id}) {
		t.Fatalf("preview lost metadata or group ref: %+v", imported)
	}
	draft, err = json.Marshal(imported)
	if err != nil {
		t.Fatal(err)
	}
	missing := do(t, cleanHandler, "PUT", "/api/config", string(draft), clean.Token, lan)
	if missing.Code != http.StatusUnprocessableEntity || strings.Contains(missing.Body.String(), restored.dir) || !strings.Contains(missing.Body.String(), "upload or fetch it again") || len(restored.cfg.NativeRuleSets) != 0 {
		t.Fatalf("missing blob must not apply or expose the storage path: %d %s", missing.Code, missing.Body)
	}
	backup := do(t, h, "GET", path, "", s.Token, lan)
	if backup.Code != http.StatusOK || !bytes.Equal(backup.Body.Bytes(), data) ||
		backup.Header().Get("Content-Type") != "application/octet-stream" || backup.Header().Get("Cache-Control") != "no-store" ||
		backup.Header().Get("Content-Disposition") != `attachment; filename="`+digest+`.srs"` {
		t.Fatalf("binary backup: %d %v %x", backup.Code, backup.Header(), backup.Body.Bytes())
	}
	staged := resourceResponse[map[string]string](t, cleanHandler, resourceRequest(nativeSRSPath+"/stage", "application/octet-stream", bytes.NewReader(backup.Body.Bytes()), clean.Token), http.StatusOK)
	if staged["digest"] != digest {
		t.Fatalf("restored file digest = %+v, want %s", staged, digest)
	}
	if got := do(t, cleanHandler, "PUT", "/api/config", string(draft), clean.Token, lan); got.Code != http.StatusOK || !slices.Equal(restored.cfg.NativeRuleSets, []model.NativeRuleSet{source}) {
		t.Fatalf("apply restored file: %d %s", got.Code, got.Body)
	}
}

func TestNativeSRSURLRefreshAndStatus(t *testing.T) {
	s, d := nativeSRSTestServer(t)
	h := s.Handler()
	const sourceURL = "https://example.com/raw/rules.srs?private-query-token=example"
	r := resourceRequest(nativeSRSPath+"/stage", "application/json; charset=utf-8", strings.NewReader(`{"url":"`+sourceURL+`"}`), s.Token)
	got := resourceResponse[map[string]string](t, h, r, http.StatusOK)
	if got["digest"] != fmt.Sprintf("%x", sha256.Sum256([]byte("remote rule set"))) || d.fetchURL != sourceURL || d.applyCalls != 0 {
		t.Fatalf("URL staging response = %+v, apply count = %d", got, d.applyCalls)
	}

	d.statuses = []daemon.NativeSRSStatus{
		{ID: "remote", ActiveDigest: got["digest"], ActiveRuleCount: 7, PendingDigest: strings.Repeat("a", 64), CheckedAt: 1710000000, ActiveAt: 1709999999},
		{ID: "inactive"},
	}
	const refresh = nativeSRSPath + "/remote/refresh"
	d.err = fmt.Errorf("%w: /private/storage/config.yaml", daemon.ErrConfigNotSaved)
	if w := do(t, h, "POST", refresh, "", s.Token, lan); w.Code != http.StatusNoContent || w.Body.Len() != 0 {
		t.Fatalf("active but unsaved refresh: %d %s", w.Code, w.Body)
	}
	d.err = nil
	if w := do(t, h, "POST", refresh, "", s.Token, lan); w.Code != http.StatusNoContent || w.Body.Len() != 0 {
		t.Fatalf("pending refresh: %d %s", w.Code, w.Body)
	}
	d.err = fmt.Errorf("%w: /private/storage/config.yaml", daemon.ErrNativeSRSActivationBlocked)
	if got := decodeResourceResponse[map[string]string](t, do(t, h, "POST", refresh, "", s.Token, lan), http.StatusConflict); got["error"] != daemon.ErrNativeSRSActivationBlocked.Error() {
		t.Fatalf("blocked refresh response = %+v", got)
	}
	d.err = nil
	status := decodeResourceResponse[[]map[string]any](t, do(t, h, "GET", nativeSRSPath, "", s.Token, lan), http.StatusOK)
	if len(status) != 2 || len(status[0]) != 6 || status[0]["id"] != "remote" || status[0]["active_digest"] != got["digest"] ||
		status[0]["active_rule_count"] != float64(7) || status[0]["pending_digest"] != strings.Repeat("a", 64) ||
		status[0]["checked_at"] != float64(1710000000) || status[0]["active_at"] != float64(1709999999) ||
		len(status[1]) != 1 || status[1]["id"] != "inactive" {
		t.Fatalf("status wire shape = %+v", status)
	}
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
	if body.read {
		t.Fatal("advertised oversized upload was read")
	}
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
		if response["error"] != tc.want {
			t.Fatalf("error response = %+v, want %q", response, tc.want)
		}
	}
	d.err = &os.PathError{Op: "open", Path: secret, Err: os.ErrPermission}
	digest := strings.Repeat("a", 64)
	blob := nativeSRSPath + "/blob/" + digest
	if got := decodeResourceResponse[map[string]string](t, do(t, h, "GET", blob, "", s.Token, lan), http.StatusInternalServerError); got["error"] != "could not read native SRS backup" {
		t.Fatalf("unsafe backup error: %+v", got)
	}
	d.err = nil
	decodeResourceResponse[map[string]string](t, do(t, h, "GET", blob, "", s.Token, lan), http.StatusNotFound)
	file, err := os.Create(filepath.Join(d.dir, digest))
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(file.Truncate(resourceexchange.MaxNativeSRSBytes+1), file.Close()); err != nil {
		t.Fatal(err)
	}
	decodeResourceResponse[map[string]string](t, do(t, h, "GET", blob, "", s.Token, lan), http.StatusInternalServerError)
}
