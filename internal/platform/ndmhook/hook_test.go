package ndmhook

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var quietLog = slog.New(slog.NewTextHandler(io.Discard, nil))

func fixture(t *testing.T) paths {
	t.Helper()
	dir, err := os.MkdirTemp("", "ndmh-")
	require.NoError(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	dir, err = filepath.EvalSymlinks(dir)
	require.NoError(t, err)
	p := paths{Core: filepath.Join(dir, "ndm.sock"), HookDir: filepath.Join(dir, "ndm", "netfilter.d"), StateDir: filepath.Join(dir, "run"), Binary: filepath.Join(dir, "absent-binary"), Config: filepath.Join(dir, "config.yaml")}
	require.NoError(t, os.WriteFile(p.Config, []byte("synthetic config"), 0600))
	require.NoError(t, os.Mkdir(filepath.Dir(p.HookDir), 0700))
	core, err := net.ListenUnix("unix", &net.UnixAddr{Name: p.Core, Net: "unix"})
	require.NoError(t, err)
	t.Cleanup(func() { core.Close() })
	return p
}

func runHook(t *testing.T, path, family, table string) {
	t.Helper()
	cmd := exec.Command("/bin/sh", path)
	// No executable lookup is available: the callback must use shell builtins.
	cmd.Env = []string{"PATH=/nonexistent", "type=" + family, "table=" + table}
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "hook failed: %s", out)
}

func TestShellCallbackFiltersEventsWithoutHelper(t *testing.T) {
	for _, tc := range []struct {
		family, table string
		want          bool
	}{
		{"iptables", "nat", true}, {"iptables", "filter", true}, {"iptables", "mangle", true}, {"", "nat", true},
		{"ip6tables", "nat", false}, {"iptables", "raw", false}, {"iptables", "", false}, {"unexpected", "nat", false},
	} {
		t.Run(tc.family+"/"+tc.table, func(t *testing.T) {
			p := fixture(t)
			events := make(chan struct{}, 10)
			h, err := start(p, func() {
				select {
				case events <- struct{}{}:
				default:
				}
			}, quietLog)
			require.NoError(t, err)
			require.NotNil(t, h)
			defer h.Close()
			runHook(t, p.hook(), tc.family, tc.table)
			if tc.want {
				select {
				case <-events:
				case <-time.After(time.Second):
					require.FailNow(t, "shell callback did not notify")
				}
			} else {
				select {
				case <-events:
					require.FailNow(t, "irrelevant callback notified")
				case <-time.After(30 * time.Millisecond):
				}
			}
		})
	}
}

func TestHookCleanupAndQueuedCallback(t *testing.T) {
	p := fixture(t)
	h, err := start(p, func() {}, quietLog)
	require.NoError(t, err)
	info, err := os.Stat(p.hook())
	require.NoError(t, err, "hook not executable")
	require.Equal(t, os.FileMode(0755), info.Mode().Perm(), "hook not executable")
	script, err := os.ReadFile(p.hook())
	require.NoError(t, err)
	queued := filepath.Join(filepath.Dir(p.Core), "queued.sh")
	os.WriteFile(queued, script, 0700)
	h.Close()
	h.Close()
	runHook(t, queued, "iptables", "nat")
	for _, path := range []string{p.hook(), p.event()} {
		_, err := os.Lstat(path)
		require.ErrorIs(t, err, os.ErrNotExist, "owned artifact remains: %s", path)
	}
}

func TestUnsupportedPlatformDoesNotCreateArtifacts(t *testing.T) {
	for _, kind := range []string{"core absent", "opkg absent", "core file"} {
		t.Run(kind, func(t *testing.T) {
			p := fixture(t)
			switch kind {
			case "core absent":
				p.Core += "-absent"
			case "opkg absent":
				p.HookDir = filepath.Join(filepath.Dir(p.HookDir), "absent", "netfilter.d")
			case "core file":
				p.Core += "-file"
				os.WriteFile(p.Core, nil, 0600)
			}
			h, err := start(p, func() { assert.Fail(t, "unexpected event") }, quietLog)
			require.NoError(t, err, "unsupported platform")
			require.Nil(t, h, "unsupported platform")
			_, err = os.Stat(p.StateDir)
			require.ErrorIs(t, err, os.ErrNotExist, "created runtime state on unsupported platform")
		})
	}
	h, err := Start("/custom/config.yaml", func() { assert.Fail(t, "unexpected event") }, quietLog)
	require.NoError(t, err, "custom launch enabled hook")
	require.Nil(t, h, "custom launch enabled hook")
}

// OpenWrt may use the managed /opt layout without providing an NDM dispatcher.
// Exercise the startup policy as Linux/root so earlier launch gates cannot hide writes.
func TestManagedLinuxWithoutNDMDoesNotCreateArtifacts(t *testing.T) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("requires Linux/root to exercise the complete managed launch path")
	}
	exe, err := os.Executable()
	require.NoError(t, err)
	for _, kind := range []string{"native OpenWrt", "OPKG directory without NDM", "stale regular socket path"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			p := paths{
				Core: filepath.Join(root, "ndm.core.socket"), Binary: exe, Config: filepath.Join(root, "config.yaml"),
				HookDir:  filepath.Join(root, "opt/etc/ndm/netfilter.d"),
				StateDir: filepath.Join(root, "var/run/keenproxy/netfilter"),
			}
			require.NoError(t, os.WriteFile(p.Config, nil, 0600))
			if kind != "native OpenWrt" {
				require.NoError(t, os.MkdirAll(filepath.Dir(p.HookDir), 0755))
			}
			if kind == "stale regular socket path" {
				require.NoError(t, os.WriteFile(p.Core, []byte("not an NDM socket"), 0600))
			}
			h, err := startForLaunch(p, launch{runtime.GOOS, os.Geteuid(), p.Config, exe}, func() { assert.Fail(t, "unexpected NDM notification") }, quietLog)
			require.NoError(t, err, "non-NDM Linux enabled callbacks")
			require.Nil(t, h, "non-NDM Linux enabled callbacks")
			h.Close()
			for _, path := range []string{p.HookDir, p.StateDir} {
				_, err := os.Lstat(path)
				require.ErrorIs(t, err, os.ErrNotExist, "created hook artifacts on non-NDM Linux: %s", path)
			}
		})
	}
}

func TestForeignArtifactsPreservedAndFailedSetupReleasesLock(t *testing.T) {
	for _, kind := range []string{"public state", "state symlink", "event file", "event symlink", "hook file", "hook symlink"} {
		t.Run(kind, func(t *testing.T) {
			p := fixture(t)
			os.MkdirAll(p.StateDir, 0700)
			os.MkdirAll(p.HookDir, 0700)
			conflict := ""
			switch kind {
			case "public state":
				os.Chmod(p.StateDir, 0755)
			case "state symlink":
				os.Remove(p.StateDir)
				os.Mkdir(p.StateDir+"-target", 0700)
				os.Symlink(p.StateDir+"-target", p.StateDir)
			case "event file":
				conflict = p.event()
				os.WriteFile(conflict, []byte("foreign"), 0600)
			case "event symlink":
				conflict = p.event()
				os.Symlink(p.Core, conflict)
			case "hook file":
				conflict = p.hook()
				os.WriteFile(conflict, []byte("#!/bin/sh\necho foreign\n"), 0755)
			case "hook symlink":
				conflict = p.hook()
				os.Symlink(p.Core, conflict)
			}
			h, err := start(p, func() {}, quietLog)
			if h != nil {
				h.Close()
			}
			require.Error(t, err, "foreign artifact accepted")
			if conflict != "" {
				_, err := os.Lstat(conflict)
				require.NoError(t, err, "foreign artifact removed")
				os.Remove(conflict)
			}
			if kind == "state symlink" {
				os.Remove(p.StateDir)
				os.Mkdir(p.StateDir, 0700)
			}
			os.Chmod(p.StateDir, 0700)
			h, err = start(p, func() {}, quietLog)
			require.NoError(t, err, "setup leaked ownership")
			require.NotNil(t, h, "setup leaked ownership")
			h.Close()
		})
	}
}

func TestStaleOwnedFilesAndOperatorReplacement(t *testing.T) {
	p := fixture(t)
	os.MkdirAll(p.StateDir, 0700)
	os.MkdirAll(p.HookDir, 0700)
	os.WriteFile(p.event(), []byte(eventValue), 0600)
	os.WriteFile(p.hook(), []byte(marker+"\nold owned script\n"), 0755)
	h, err := start(p, func() {}, quietLog)
	require.NoError(t, err)
	foreign := []byte("operator replacement")
	os.WriteFile(p.hook(), foreign, 0755)
	os.WriteFile(p.event(), foreign, 0600)
	h.Close()
	for _, path := range []string{p.hook(), p.event()} {
		body, err := os.ReadFile(path)
		require.NoError(t, err, "cleanup removed operator replacement")
		require.Equal(t, string(foreign), string(body), "cleanup removed operator replacement")
	}
}

func TestCloseKeepsOwnershipUntilCallbackCompletes(t *testing.T) {
	p := fixture(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	h, err := start(p, func() { once.Do(func() { close(entered) }); <-release }, quietLog)
	require.NoError(t, err)
	runHook(t, p.hook(), "iptables", "nat")
	select {
	case <-entered:
	case <-time.After(time.Second):
		require.FailNow(t, "callback missing")
	}
	done := make(chan struct{})
	go func() { h.Close(); close(done) }()
	defer func() { close(release); <-done }()
	// Wait for watcher shutdown while callback completion still retains ownership.
	for {
		select {
		case _, ok := <-h.watcher.Events:
			if !ok {
				goto closed
			}
		case <-time.After(time.Second):
			require.FailNow(t, "watcher did not close")
		}
	}
closed:
	next, err := start(p, func() {}, quietLog)
	if next != nil {
		next.Close()
	}
	require.Error(t, err, "new instance stole ownership during Close")
}

func TestHookKeepsOwnershipMarkerValidDuringCallbacks(t *testing.T) {
	p := fixture(t)
	invalid := make(chan struct{}, 1)
	h, err := start(p, func() {
		body, err := os.ReadFile(p.event())
		if err != nil || string(body) != eventValue {
			select {
			case invalid <- struct{}{}:
			default:
			}
		}
	}, quietLog)
	require.NoError(t, err)
	defer h.Close()
	cmd := exec.Command("/bin/sh", "-c", `i=0; while [ "$i" -lt 2000 ]; do . "$1"; i=$((i+1)); done`, "sh", p.hook())
	cmd.Env = []string{"PATH=/nonexistent", "type=iptables", "table=nat"}
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "callbacks: %s", out)
	select {
	case <-invalid:
		require.FailNow(t, "callback transiently corrupted ownership marker")
	default:
	}
}

func TestManagedLaunchPolicy(t *testing.T) {
	for _, kind := range []string{"supported", "other OS", "unprivileged", "custom config", "other executable", "missing binary", "symlink executable", "clean config", "relative config", "symlink config", "missing config", "distinct config"} {
		t.Run(kind, func(t *testing.T) {
			p := fixture(t)
			os.WriteFile(p.Binary, []byte("fixture executable"), 0700)
			host := launch{OS: "linux", UID: 0, Config: p.Config, Executable: p.Binary}
			switch kind {
			case "clean config":
				host.Config = filepath.Dir(p.Config) + "//./config.yaml"
			case "relative config":
				cwd, err := os.Getwd()
				require.NoError(t, err)
				host.Config, err = filepath.Rel(cwd, p.Config)
				require.NoError(t, err)
			case "symlink config":
				host.Config = p.Config + "-alias"
				require.NoError(t, os.Symlink(p.Config, host.Config))
			case "missing config":
				os.Remove(p.Config)
			case "distinct config":
				host.Config = p.Config + "-other"
				os.WriteFile(host.Config, []byte("synthetic config"), 0600)
			case "other OS":
				host.OS = "darwin"
			case "unprivileged":
				host.UID = 1000
			case "custom config":
				host.Config = "/custom/config.yaml"
			case "other executable":
				host.Executable = "/other/binary"
			case "missing binary":
				os.Remove(p.Binary)
			case "symlink executable":
				actual := p.Binary + "-actual"
				os.Rename(p.Binary, actual)
				os.Symlink(actual, p.Binary)
				host.Executable = actual
			}
			h, err := startForLaunch(p, host, func() {}, quietLog)
			require.NoError(t, err)
			want := kind == "supported" || kind == "symlink executable" || kind == "clean config" || kind == "relative config" || kind == "symlink config"
			require.Equal(t, want, h != nil, "managed policy %s", kind)
			h.Close()
		})
	}
}

func TestHookIgnoresUnrelatedFilesystemEvents(t *testing.T) {
	p := fixture(t)
	events := make(chan struct{}, 10)
	h, err := start(p, func() { events <- struct{}{} }, quietLog)
	require.NoError(t, err)
	defer h.Close()
	os.WriteFile(filepath.Join(p.StateDir, "unrelated"), []byte("other"), 0600)
	os.Chmod(p.event(), 0640)
	select {
	case <-events:
		require.FailNow(t, "unrelated filesystem change requested repair")
	case <-time.After(50 * time.Millisecond):
	}
	runHook(t, p.hook(), "iptables", "nat")
	select {
	case <-events:
	case <-time.After(time.Second):
		require.FailNow(t, "valid event lost after unrelated changes")
	}
}

func TestHookPreservesReplacedInodesOnClose(t *testing.T) {
	for _, kind := range []string{"same content", "symlink", "absent"} {
		t.Run(kind, func(t *testing.T) {
			p := fixture(t)
			h, err := start(p, func() {}, quietLog)
			require.NoError(t, err)
			body, _ := os.ReadFile(p.hook())
			os.Rename(p.hook(), p.hook()+"-previous")
			switch kind {
			case "same content":
				os.WriteFile(p.hook(), body, 0755)
			case "symlink":
				os.Symlink(p.hook()+"-previous", p.hook())
			}
			h.Close()
			if kind != "absent" {
				_, err := os.Lstat(p.hook())
				require.NoError(t, err, "replacement removed")
			}
		})
	}
}

func TestHookContinuesAfterWatcherError(t *testing.T) {
	p := fixture(t)
	events := make(chan struct{}, 10)
	h, err := start(p, func() { events <- struct{}{} }, quietLog)
	require.NoError(t, err)
	defer h.Close()
	h.watcher.Errors <- errors.New("synthetic event overflow")
	runHook(t, p.hook(), "iptables", "nat")
	select {
	case <-events:
	case <-time.After(time.Second):
		require.FailNow(t, "watcher stopped after recoverable error")
	}
}

func TestHookInstallationFailureReleasesWatcher(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory write permissions")
	}
	p := fixture(t)
	os.Mkdir(p.HookDir, 0500)
	defer os.Chmod(p.HookDir, 0700)
	h, err := start(p, func() {}, quietLog)
	require.Nil(t, h, "read-only hook directory accepted")
	require.Error(t, err, "read-only hook directory accepted")
	os.Chmod(p.HookDir, 0700)
	h, err = start(p, func() {}, quietLog)
	require.NoError(t, err, "setup failure retained watcher ownership")
	require.NotNil(t, h, "setup failure retained watcher ownership")
	h.Close()
}

func TestHookLaunchMatchesHost(t *testing.T) {
	p := fixture(t)
	exe, err := os.Executable()
	require.NoError(t, err)
	p.Binary = exe
	h, err := startForLaunch(p, launch{runtime.GOOS, os.Geteuid(), p.Config, exe}, func() {}, quietLog)
	require.NoError(t, err)
	defer h.Close()
	want := runtime.GOOS == "linux" && os.Geteuid() == 0
	require.Equal(t, want, h != nil, "public startup enabled")
}
