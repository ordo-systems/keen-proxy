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
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/runtime/update"
	"github.com/stretchr/testify/require"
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
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0755))
	require.NoError(t, os.WriteFile(path, []byte(content), mode))
}

func TestEntwarePackagesInstallHTTPFlow(t *testing.T) {
	const base = "/api/diagnostics/entware-packages"
	s, prefix, logBuf := setupEntwareServer(t)
	h := s.Handler()

	// Pre-install curl and ca-bundle; leave openssl-util, wget-ssl, and flock missing.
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
      flock)
        printf '#!/bin/sh\nexit 0\n' > "` + filepath.Join(prefix, "bin/flock") + `"
        chmod 755 "` + filepath.Join(prefix, "bin/flock") + `"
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
	w := postInstall(context.Background(), "secret", nil)
	require.Equal(t, http.StatusConflict, w.Code, "config issue: %s", w.Body)
	writeExecFile(t, opkgConf, "src/gz entware http://bin.entware.net/aarch64-k3.10\ndest root /\n", 0644)

	// 409 when a package transaction is pending (ErrBusy).
	pendingMarker := filepath.Join(prefix, "share/keenproxy/package-install-in-progress")
	writeExecFile(t, pendingMarker, "pending\n", 0600)
	w = postInstall(context.Background(), "secret", nil)
	require.Equal(t, http.StatusConflict, w.Code, "pending transaction: %s", w.Body)
	require.NoError(t, os.Remove(pendingMarker))

	// 422 when opkg command fails; private feed credentials must not leak into HTTP body or slog.
	writeExecFile(t, failMarker, "1\n", 0600)
	w = postInstall(context.Background(), "secret", nil)
	require.Equal(t, http.StatusUnprocessableEntity, w.Code, "opkg failure: %s", w.Body)
	leaked := w.Body.String() + "\n" + logBuf.String()
	require.NotContains(t, leaked, "TOP_SECRET_TOKEN", "private feed credentials leaked in 422 response or slog")
	require.NotContains(t, leaked, "private-feed.example", "private feed credentials leaked in 422 response or slog")
	require.Contains(t, w.Body.String(), "opkg update failed (exit 1)", "expected classified error in 422 body")
	require.NoError(t, os.Remove(failMarker))

	// 200 with a canceled client context (simulating browser disconnect after admission)
	// and one-shot bearer token: installs missing packages, re-probes, does not set session cookie.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	w = postInstall(canceledCtx, "secret", nil)
	require.Equal(t, http.StatusOK, w.Code, "install success with canceled client context: %s", w.Body)
	require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	require.Empty(t, w.Header().Get("Set-Cookie"))
	var got entwarePackagesResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got), "decode install response: %s", w.Body)
	require.True(t, got.Applicable, "unexpected post-install status: %+v", got)
	require.True(t, got.Ready, "unexpected post-install status: %+v", got)
	require.False(t, got.CanInstall, "unexpected post-install status: %+v", got)
	require.True(t, got.OpkgAvailable, "unexpected post-install status: %+v", got)
	require.False(t, got.ConfigUnreadable, "unexpected post-install status: %+v", got)
	require.True(t, got.TokenRequired, "unexpected post-install status: %+v", got)
	require.Len(t, got.Packages, 5, "expected all five prerequisite packages, got %+v", got.Packages)
	for _, pkg := range got.Packages {
		require.True(t, pkg.Installed, "expected all packages installed after 200, got %+v", got.Packages)
	}

	// 200 idempotent call with session cookie reports token_required=false.
	cookie := loginPanelSession(t, h, routerOrigin)
	w = postInstall(context.Background(), "", cookie)
	require.Equal(t, http.StatusOK, w.Code, "idempotent install with session: %s", w.Body)
	got = entwarePackagesResponse{}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
	require.True(t, got.Ready, "unexpected session install response: %+v", got)
	require.False(t, got.TokenRequired, "unexpected session install response: %+v", got)
}
