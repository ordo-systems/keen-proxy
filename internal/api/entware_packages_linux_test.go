//go:build linux

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/runtime/update"
)

func setupEntwareServer(t *testing.T) (*Server, string, *bytes.Buffer) {
	t.Helper()
	root := t.TempDir()
	prefix := filepath.Join(root, "opt")
	dir := filepath.Join(prefix, "var/lib/keenproxy/updates")
	meta := filepath.Join(prefix, "share/keenproxy/release")
	writeExecFile(t, meta, "current v0.5.0\nvariant full\n", 0600)
	writeExecFile(t, filepath.Join(prefix, "etc/opkg.conf"), "src/gz entware http://bin.entware.net/aarch64-k3.10\ndest root /\n", 0644)

	var logBuf bytes.Buffer
	s, fake := newServer()
	fake.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
	s.Updates = update.NewAt(meta, dir, prefix, "/bin/sh", "arm64", "entware", slog.New(slog.NewTextHandler(&logBuf, nil)))
	return s, prefix, &logBuf
}

func writeExecFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func TestEntwarePackagesInstallHTTPFlow(t *testing.T) {
	const base = "/api/diagnostics/entware-packages"
	s, prefix, logBuf := setupEntwareServer(t)
	h := s.Handler()

	// Pre-install curl and ca-bundle; leave openssl-util and wget-ssl missing.
	writeExecFile(t, filepath.Join(prefix, "bin/curl"), "#!/bin/sh\nexit 0\n", 0755)
	writeExecFile(t, filepath.Join(prefix, "etc/ssl/certs/ca-certificates.crt"), "CERT\n", 0644)

	failMarker := filepath.Join(prefix, "fail-opkg")
	opkgScript := `#!/bin/sh
if [ -f "` + failMarker + `" ]; then
  echo "Downloading https://user:TOP_SECRET_TOKEN@private-feed.example/Packages.gz" >&2
  exit 1
fi
if [ "$1" = "install" ]; then
  shift
  for pkg in "$@"; do
    case "$pkg" in
      openssl-util)
        printf '#!/bin/sh\nexit 0\n' > "` + filepath.Join(prefix, "bin/openssl") + `"
        chmod 755 "` + filepath.Join(prefix, "bin/openssl") + `"
        ;;
      wget-ssl)
        printf '#!/bin/sh\necho +https\n' > "` + filepath.Join(prefix, "bin/wget") + `"
        chmod 755 "` + filepath.Join(prefix, "bin/wget") + `"
        ;;
    esac
  done
fi
exit 0
`
	writeExecFile(t, filepath.Join(prefix, "bin/opkg"), opkgScript, 0755)

	postInstall := func(ctx context.Context, token string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", routerOrigin+base+"/install", nil).WithContext(ctx)
		r.RemoteAddr = lan
		r.Header.Set("Origin", routerOrigin)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	// 409 when opkg.conf has forbidden option.
	opkgConf := filepath.Join(prefix, "etc/opkg.conf")
	writeExecFile(t, opkgConf, "option no_check_certificate 1\n", 0644)
	if w := postInstall(context.Background(), "secret", nil); w.Code != http.StatusConflict {
		t.Fatalf("config issue: got %d %s, want 409", w.Code, w.Body)
	}
	writeExecFile(t, opkgConf, "src/gz entware http://bin.entware.net/aarch64-k3.10\ndest root /\n", 0644)

	// 409 when a package transaction is pending (ErrBusy).
	pendingMarker := filepath.Join(prefix, "share/keenproxy/package-install-in-progress")
	writeExecFile(t, pendingMarker, "pending\n", 0600)
	if w := postInstall(context.Background(), "secret", nil); w.Code != http.StatusConflict {
		t.Fatalf("pending transaction: got %d %s, want 409", w.Code, w.Body)
	}
	if err := os.Remove(pendingMarker); err != nil {
		t.Fatal(err)
	}

	// 422 when opkg command fails; private feed credentials must not leak into HTTP body or slog.
	writeExecFile(t, failMarker, "1\n", 0600)
	w := postInstall(context.Background(), "secret", nil)
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("opkg failure: got %d %s, want 422", w.Code, w.Body)
	}
	leaked := w.Body.String() + "\n" + logBuf.String()
	if strings.Contains(leaked, "TOP_SECRET_TOKEN") || strings.Contains(leaked, "private-feed.example") {
		t.Fatalf("private feed credentials leaked in 422 response or slog: %s", leaked)
	}
	if !strings.Contains(w.Body.String(), "opkg update failed (exit 1)") {
		t.Fatalf("expected classified error in 422 body, got %s", w.Body)
	}
	if err := os.Remove(failMarker); err != nil {
		t.Fatal(err)
	}

	// 200 with a canceled client context (simulating browser disconnect after admission)
	// and one-shot bearer token: installs missing packages, re-probes, does not set session cookie.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	w = postInstall(canceledCtx, "secret", nil)
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Set-Cookie") != "" {
		t.Fatalf("install success with canceled client context: got %d %s", w.Code, w.Body)
	}
	var got entwarePackagesResponse
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode install response: %v: %s", err, w.Body)
	}
	if !got.Applicable || !got.Ready || got.CanInstall || !got.OpkgAvailable || got.ConfigUnreadable || !got.TokenRequired {
		t.Fatalf("unexpected post-install status: %+v", got)
	}
	for _, pkg := range got.Packages {
		if !pkg.Installed {
			t.Fatalf("expected all packages installed after 200, got %+v", got.Packages)
		}
	}

	// 200 idempotent call with session cookie reports token_required=false.
	cookie := loginPanelSession(t, h, routerOrigin)
	w = postInstall(context.Background(), "", cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("idempotent install with session: got %d %s", w.Code, w.Body)
	}
	got = entwarePackagesResponse{}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || !got.Ready || got.TokenRequired {
		t.Fatalf("unexpected session install response: %+v (%v)", got, err)
	}
}
