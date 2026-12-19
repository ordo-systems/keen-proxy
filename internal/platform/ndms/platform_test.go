package ndms

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestSocketAvailable(t *testing.T) {
	dir := t.TempDir()

	if SocketAvailable("") {
		t.Fatal("empty path must not report an available socket")
	}
	if SocketAvailable(filepath.Join(dir, "missing.sock")) {
		t.Fatal("missing path must not report an available socket")
	}
	if SocketAvailable(dir) {
		t.Fatal("directory must not report an available socket")
	}

	regular := filepath.Join(dir, "regular")
	if err := os.WriteFile(regular, []byte("not-a-socket"), 0o600); err != nil {
		t.Fatalf("write regular file: %v", err)
	}
	if SocketAvailable(regular) {
		t.Fatal("regular file must not report an available socket")
	}

	// Keep the socket path short to stay within Unix sun_path limits on macOS.
	sockDir, err := os.MkdirTemp("/tmp", "ndms-sock-*")
	if err != nil {
		t.Fatalf("create short socket temp dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "ndm.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix socket: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	if !SocketAvailable(sockPath) {
		t.Fatalf("SocketAvailable(%q) = false, want true", sockPath)
	}
	if !platformReady("linux", sockPath) {
		t.Fatalf("platformReady(linux, %q) = false, want true", sockPath)
	}
	if platformReady("darwin", sockPath) {
		t.Fatalf("platformReady(darwin, %q) = true, want false", sockPath)
	}
	if platformReady("linux", filepath.Join(dir, "missing.sock")) {
		t.Fatal("platformReady(linux, missing) = true, want false")
	}
}
