package ndms

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSocketAvailable(t *testing.T) {
	dir := t.TempDir()

	require.False(t, SocketAvailable(""), "empty path must not report an available socket")
	require.False(t, SocketAvailable(filepath.Join(dir, "missing.sock")), "missing path must not report an available socket")
	require.False(t, SocketAvailable(dir), "directory must not report an available socket")

	regular := filepath.Join(dir, "regular")
	require.NoError(t, os.WriteFile(regular, []byte("not-a-socket"), 0o600), "write regular file")
	require.False(t, SocketAvailable(regular), "regular file must not report an available socket")

	// Keep the socket path short to stay within Unix sun_path limits on macOS.
	sockDir, err := os.MkdirTemp("/tmp", "ndms-sock-*")
	require.NoError(t, err, "create short socket temp dir")
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "ndm.sock")
	ln, err := net.Listen("unix", sockPath)
	require.NoError(t, err, "listen unix socket")
	t.Cleanup(func() { _ = ln.Close() })

	require.True(t, SocketAvailable(sockPath), "SocketAvailable(%q)", sockPath)
	require.True(t, platformReady("linux", sockPath), "platformReady(linux, %q)", sockPath)
	require.False(t, platformReady("darwin", sockPath), "platformReady(darwin, %q)", sockPath)
	require.False(t, platformReady("linux", filepath.Join(dir, "missing.sock")), "platformReady(linux, missing)")
}
