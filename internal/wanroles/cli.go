package wanroles

import (
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"time"
)

const (
	showInterfaces = "show interface"
	showPolicy     = "show ip policy"
	readBudget     = 500 * time.Millisecond
	maxOutput      = 1 << 20
)

// Read samples firmware roles from the stock local NDMS socket and retains
// exclusions for the process lifetime. No CLI response proves that an earlier
// uplink exclusion is safe to remove. A clean restart has no retained evidence.
func Read(ctx context.Context, links []net.Interface) View {
	return daemonRoles.read(ctx, links, ndmsReady, ndmc, localAddresses)
}

// FromInventory reuses a bounded show interface response already read by the
// caller. Policy egress is still queried on an NDMS platform.
func FromInventory(ctx context.Context, links []net.Interface, raw []byte) View {
	if len(links) == 0 || ctx.Err() != nil {
		return View{}
	}
	ctx, cancel := context.WithTimeout(ctx, readBudget)
	defer cancel()
	var query func(context.Context, string) []byte
	if ndmsReady() {
		query = ndmc
	}
	return inventoryView(ctx, links, raw, query, localAddresses)
}

func ndmsReady() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	info, err := os.Stat("/var/run/ndm.core.socket")
	return err == nil && info.Mode()&os.ModeSocket != 0
}

func ndmc(ctx context.Context, command string) []byte {
	return runCLI(ctx, command, exec.CommandContext)
}

// runCLI permits only fixed read-only commands and never runs a shell or
// looks up executables on PATH. Stock CLI error statuses can be on either pipe.
func runCLI(ctx context.Context, command string, commandContext func(context.Context, string, ...string) *exec.Cmd) []byte {
	if ctx.Err() != nil || command != showInterfaces && command != showPolicy {
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := commandContext(ctx, "/bin/ndmc", "-c", command)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil
	}
	defer stdout.Close()
	cmd.Stderr = cmd.Stdout
	// Closing our pipe also unblocks the reader if a descendant inherits it.
	stop := context.AfterFunc(ctx, func() { _ = stdout.Close() })
	defer stop()
	if cmd.Start() != nil {
		return nil
	}
	raw, readErr := io.ReadAll(io.LimitReader(stdout, maxOutput+1))
	if readErr != nil || len(raw) > maxOutput {
		cancel()
	}
	if err := cmd.Wait(); err != nil || ctx.Err() != nil || readErr != nil || len(raw) > maxOutput {
		return nil
	}
	return raw
}
