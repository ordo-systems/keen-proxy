//go:build linux

package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/update"
	"github.com/ordo-systems/keen-proxy/tools"
	"github.com/stretchr/testify/require"
)

type packageDefaultReleaseTransport func(*http.Request) (*http.Response, error)

func (f packageDefaultReleaseTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func writePackageDefaultAPIFixtureFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0755))
	require.NoError(t, os.WriteFile(path, []byte(content), mode))
}

func newPackageDefaultDispatchServer(t *testing.T, optOut bool) (*Server, string) {
	t.Helper()
	root := t.TempDir()
	share := filepath.Join(root, "share/keenproxy")
	dir := filepath.Join(root, "var/lib/keenproxy/updates")
	metadata := filepath.Join(share, "release")
	require.NoError(t, os.MkdirAll(share, 0700))
	writePackageDefaultAPIFixtureFile(t, metadata, "current v0.4.0\nprevious v0.3.0\nvariant full\n", 0644)
	writePackageDefaultAPIFixtureFile(t, filepath.Join(root, "etc/keenproxy/config.yaml"), "mode: redirect\n", 0600)
	writePackageDefaultAPIFixtureFile(t, filepath.Join(root, "bin/keenproxy"), "", 0755)
	writePackageDefaultAPIFixtureFile(t, filepath.Join(root, "bin/opkg"), "", 0755)
	writePackageDefaultAPIFixtureFile(t, filepath.Join(root, "etc/opkg.conf"), "src/gz entware http://bin.entware.net/aarch64-k3.10\ndest root /\n", 0644)
	writePackageDefaultAPIFixtureFile(t, filepath.Join(root, "bin/openssl"), "#!/bin/sh\nexit 0\n", 0755)
	writePackageDefaultAPIFixtureFile(t, filepath.Join(root, "bin/wget"), "#!/bin/sh\necho '+https'\n", 0755)
	writePackageDefaultAPIFixtureFile(t, filepath.Join(root, "etc/ssl/certs/ca-certificates.crt"), "CERT\n", 0644)
	writePackageDefaultAPIFixtureFile(t, filepath.Join(root, "bin/curl"), "#!/bin/sh\nexit 0\n", 0755)
	writePackageDefaultAPIFixtureFile(t, filepath.Join(root, "bin/flock"), "#!/bin/sh\nexit 0\n", 0755)
	writePackageDefaultAPIFixtureFile(t, filepath.Join(root, "etc/init.d/rc.unslung"), "", 0755)
	writePackageDefaultAPIFixtureFile(t, filepath.Join(root, "etc/init.d/S99keenproxy"),
		"# KeenProxy Entware service\n: \"$KEENPROXY_SERVICE_LOCK_TOKEN\"\n", 0755)
	shell := filepath.Join(root, "bin/sh")
	require.NoError(t, os.Symlink("/bin/sh", shell))
	if optOut {
		writePackageDefaultAPIFixtureFile(t, filepath.Join(share, "raw-only"), "1\n", 0600)
	}
	m := update.NewAt(metadata, dir, root, shell, "arm64", "entware", slog.New(slog.DiscardHandler))
	require.NotNil(t, m, "NewAt returned nil for the fixture installation")
	s, _ := newDemoHTTP()
	s.Updates = m
	return s, root
}

func stubPackageDefaultAPIInstallers(t *testing.T) {
	t.Helper()
	oldBootstrap, oldPackage := tools.Bootstrap, tools.PackageInstall
	tools.Bootstrap = []byte(`
[ ! -e /proc/self/fd/3 ] || exit 1
printf '%s\n' "$@" > "$KEENPROXY_PREFIX/raw-arguments"
`)
	tools.PackageInstall = []byte(`
[ ! -e /proc/self/fd/3 ] || exit 1
printf '%s\n' "$@" > "$KEENPROXY_PREFIX/package-arguments"
`)
	t.Cleanup(func() {
		tools.Bootstrap, tools.PackageInstall = oldBootstrap, oldPackage
	})
}

func mockPackageDefaultAPIDefaultTransport(t *testing.T) {
	t.Helper()
	original := http.DefaultTransport
	body := `{"tag_name":"v0.5.0","assets":[` +
		`{"name":"keenproxy-linux-arm64","state":"uploaded"},` +
		`{"name":"S99keenproxy","state":"uploaded"},` +
		`{"name":"install.sh","state":"uploaded"},` +
		`{"name":"SHA256SUMS","state":"uploaded"},` +
		`{"name":"package-install.sh","state":"uploaded"},` +
		`{"name":"keenproxy.pem","state":"uploaded"}]}`
	http.DefaultTransport = packageDefaultReleaseTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != "https://api.github.com/repos/ordo-systems/keen-proxy/releases/latest" {
			return nil, fmt.Errorf("unexpected release source: %s", r.URL)
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(body)),
			Request:    r,
		}, nil
	})
	t.Cleanup(func() { http.DefaultTransport = original })
}

func waitForPackageDefaultHTTPJob(t *testing.T, h http.Handler, target string) {
	t.Helper()
	var status struct {
		Job *update.Job `json:"job"`
	}
	deadline := time.Now().Add(4 * time.Second)
	for {
		w := do(t, h, "GET", "/api/updates", "", "secret", lan)
		require.Equal(t, 200, w.Code, "GET updates while waiting for job: %s", w.Body)
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &status), "decode update status: %s", w.Body)
		if status.Job != nil && status.Job.Target == target {
			if status.Job.State == "success" {
				return
			}
			if status.Job.State == "failed" {
				require.Failf(t, "worker job failed", "%+v", status.Job)
			}
		}
		if time.Now().After(deadline) {
			require.Failf(t, "worker job did not finish", "%+v", status.Job)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestPackageDefaultLinuxHTTPInstallDispatch(t *testing.T) {
	for _, tc := range []struct {
		name         string
		optOut       bool
		body         string
		wantArgsFile string
		wantArgs     string
		absentArgs   string
	}{
		{
			name:         "omitted_default_migrates",
			body:         `{"target":"v0.5.0"}`,
			wantArgsFile: "package-arguments",
			wantArgs:     "--migrate\n--version\nv0.5.0\n--expect-current\nv0.4.0\n--expect-variant\nfull\n",
			absentArgs:   "raw-arguments",
		},
		{
			name:         "explicit_false_runs_raw",
			body:         `{"target":"v0.5.0","migrate_to_package":false}`,
			wantArgsFile: "raw-arguments",
			wantArgs:     "--version\nv0.5.0\n--expect-current\nv0.4.0\n--expect-variant\nfull\n--no-pkg-install\n",
			absentArgs:   "package-arguments",
		},
		{
			name:         "omitted_with_opt_out_runs_raw",
			optOut:       true,
			body:         `{"target":"v0.5.0"}`,
			wantArgsFile: "raw-arguments",
			wantArgs:     "--version\nv0.5.0\n--expect-current\nv0.4.0\n--expect-variant\nfull\n--no-pkg-install\n",
			absentArgs:   "package-arguments",
		},
		{
			name:         "explicit_true_with_opt_out_migrates",
			optOut:       true,
			body:         `{"target":"v0.5.0","migrate_to_package":true}`,
			wantArgsFile: "package-arguments",
			wantArgs:     "--migrate\n--version\nv0.5.0\n--expect-current\nv0.4.0\n--expect-variant\nfull\n",
			absentArgs:   "raw-arguments",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubPackageDefaultAPIInstallers(t)
			mockPackageDefaultAPIDefaultTransport(t)
			s, root := newPackageDefaultDispatchServer(t, tc.optOut)
			h := s.Handler()

			w := do(t, h, "POST", "/api/updates/check", `{}`, "secret", lan)
			require.Equal(t, 200, w.Code, "POST check: %s", w.Body)
			var checked struct {
				Latest                    string `json:"latest"`
				PackageMigrationAvailable bool   `json:"package_migration_available"`
			}
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &checked))
			require.Equal(t, "v0.5.0", checked.Latest, "checked release not eligible: %+v", checked)
			require.True(t, checked.PackageMigrationAvailable, "checked release not eligible: %+v", checked)

			w = do(t, h, "POST", "/api/updates/install", tc.body, "secret", lan)
			require.Equal(t, http.StatusAccepted, w.Code, "POST install %s: %s", tc.body, w.Body)
			waitForPackageDefaultHTTPJob(t, h, "v0.5.0")
			args, err := os.ReadFile(filepath.Join(root, tc.wantArgsFile))
			require.NoError(t, err, "%s", tc.wantArgsFile)
			require.Equal(t, tc.wantArgs, string(args), "%s", tc.wantArgsFile)
			_, err = os.Stat(filepath.Join(root, tc.absentArgs))
			require.ErrorIs(t, err, os.ErrNotExist, "%s exists unexpectedly", tc.absentArgs)
			marker := filepath.Join(root, "share/keenproxy/raw-only")
			rawMarker, markerErr := os.ReadFile(marker)
			if tc.optOut {
				require.NoError(t, markerErr, "opt-out marker")
				require.Equal(t, "1\n", string(rawMarker), "opt-out marker")
			} else {
				require.ErrorIs(t, markerErr, os.ErrNotExist, "marker created unexpectedly")
			}
		})
	}
}

func TestUpdateLogLinuxHTTP(t *testing.T) {
	root := t.TempDir()
	prefix := filepath.Join(root, "opt")
	dir := filepath.Join(prefix, "var/lib/keenproxy/updates")
	meta := filepath.Join(prefix, "share/keenproxy/release")
	writeExecFile(t, meta, "current v0.5.0\nvariant full\n", 0600)

	var logBuf bytes.Buffer
	s, fake := newServer()
	s.Token = "panel-secret-token"
	s.Log = slog.New(slog.NewTextHandler(&logBuf, nil))
	fake.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
	fake.cfg.Connections = []model.Connection{{
		Outbound: map[string]any{"password": "outbound-secret-password"},
	}}
	s.Updates = update.NewAt(meta, dir, prefix, "/bin/sh", "arm64", "entware", s.Log)
	h := s.Handler()

	// Missing installer.log returns 200 with available=false.
	w := do(t, h, "GET", "/api/updates/log", "", "panel-secret-token", lan)
	require.Equal(t, http.StatusOK, w.Code, "missing log: %s", w.Body)
	require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	require.JSONEq(t, `{"available":false,"content":""}`, w.Body.String())

	// Present installer.log is returned to a trusted-network peer (without token) with
	// panel token, daemon secrets, and private package-feed URLs redacted while keeping
	// normal public release URLs readable.
	const publicURL = "https://github.com/ordo-systems/keen-proxy/releases/download/v1.2.1/SHA256SUMS"
	logPath := filepath.Join(dir, "installer.log")
	require.NoError(t, os.WriteFile(logPath, []byte(
		"step 1\n"+
			"auth=panel-secret-token pass=outbound-secret-password\n"+
			"opkg: Downloading https://user:secretpass@private.feed.example/secret-path/Packages.gz?token=xyz\n"+
			"opkg: Downloading https://mirror.example/Packages.gz?sig=querysecret\n"+
			"fetching "+publicURL+"\n"+
			"done\n",
	), 0600))

	w = do(t, h, "GET", "/api/updates/log", "", "", lan)
	require.Equal(t, http.StatusOK, w.Code, "present log: %s", w.Body)
	require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	var got update.InstallerLog
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
	require.True(t, got.Available)
	require.False(t, got.Truncated)
	for _, secret := range []string{
		"panel-secret-token",
		"outbound-secret-password",
		"user",
		"secretpass",
		"private.feed.example",
		"secret-path",
		"xyz",
		"querysecret",
	} {
		require.NotContains(t, got.Content, secret)
		require.NotContains(t, w.Body.String(), secret)
	}
	require.Contains(t, got.Content, publicURL)
	require.Contains(t, got.Content, "step 1\n")
	require.Contains(t, got.Content, "done\n")

	// Symlink installer.log returns generic 500 without leaking filesystem paths.
	require.NoError(t, os.Remove(logPath))
	secretTarget := filepath.Join(root, "private-target.txt")
	require.NoError(t, os.WriteFile(secretTarget, []byte("should not read\n"), 0600))
	require.NoError(t, os.Symlink(secretTarget, logPath))

	w = do(t, h, "GET", "/api/updates/log", "", "panel-secret-token", lan)
	require.Equal(t, http.StatusInternalServerError, w.Code, "symlink log: %s", w.Body)
	require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	require.Contains(t, w.Body.String(), "could not read installer log")
	require.NotContains(t, w.Body.String(), logPath)
	require.NotContains(t, w.Body.String(), secretTarget)
}
