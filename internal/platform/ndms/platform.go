package ndms

import (
	"os"
	"runtime"
)

// DefaultSocketPath is the stock Keenetic/Netcraze NDM core Unix socket.
const DefaultSocketPath = "/var/run/ndm.core.socket"

// PlatformReady reports whether the host runs Linux with the stock NDM core
// socket present. The socket, not a Linux version or HTTP response, identifies
// an NDMS platform.
func PlatformReady() bool {
	return platformReady(runtime.GOOS, DefaultSocketPath)
}

// SocketAvailable reports whether path exists and refers to a Unix socket.
func SocketAvailable(path string) bool {
	if path == "" {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && info.Mode()&os.ModeSocket != 0
}

func platformReady(goos, socketPath string) bool {
	if goos != "linux" {
		return false
	}
	return SocketAvailable(socketPath)
}
