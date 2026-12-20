//go:build linux

package api

import (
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
