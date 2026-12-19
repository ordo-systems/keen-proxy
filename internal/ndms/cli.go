package ndms

import (
	"context"
	"io"
	"net/netip"
	"os/exec"
	"time"
)

const (
	// DefaultNDMCPath is the fixed Keenetic/Netcraze CLI executable path.
	DefaultNDMCPath        = "/bin/ndmc"
	CmdShowInterfaces      = "show interface"
	CmdShowWireGuardServer = "show wireguard-server"
	CLIBudget              = 2 * time.Second
	MaxCLIOutput           = 1 << 20
)

// ReadInterfaces queries NDMS interfaces via the fixed local ndmc binary when
// the stock NDM platform is ready. It returns parsed interface metadata indexed
// by IPv4 address alongside the raw show interface reply for callers that reuse it.
func ReadInterfaces(ctx context.Context) (map[netip.Addr]Interface, []byte) {
	if !PlatformReady() {
		return nil, nil
	}
	return ReadInterfacesFromCLI(ctx, exec.CommandContext)
}

// ReadInterfacesFromCLI runs show interface and, when a WireGuard interface is
// present, show wireguard-server under one shared CLIBudget deadline.
func ReadInterfacesFromCLI(ctx context.Context, commandContext func(context.Context, string, ...string) *exec.Cmd) (map[netip.Addr]Interface, []byte) {
	ctx, cancel := context.WithTimeout(ctx, CLIBudget)
	defer cancel()
	raw := RunCLI(ctx, CmdShowInterfaces, commandContext)
	interfaces := ParseInterfaces(raw)
	for _, entry := range interfaces {
		if entry.Record > 0 && entry.WireGuard {
			MarkWireGuardServer(interfaces, RunCLI(ctx, CmdShowWireGuardServer, commandContext))
			break
		}
	}
	return interfaces, raw
}

// RunCLI runs one allowlisted read-only ndmc command without invoking a shell
// or consulting PATH. It returns nil on cancellation, non-zero exit, I/O error,
// or output exceeding MaxCLIOutput.
func RunCLI(ctx context.Context, command string, commandContext func(context.Context, string, ...string) *exec.Cmd) []byte {
	if ctx.Err() != nil || command != CmdShowInterfaces && command != CmdShowWireGuardServer {
		return nil
	}
	if commandContext == nil {
		commandContext = exec.CommandContext
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := commandContext(ctx, DefaultNDMCPath, "-c", command)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil
	}
	// CLI status errors are possible on either stream regardless of exit code.
	cmd.Stderr = cmd.Stdout
	defer stdout.Close()
	// Closing our read end on cancellation also handles inherited stdout.
	stop := context.AfterFunc(ctx, func() { _ = stdout.Close() })
	defer stop()
	if cmd.Start() != nil {
		return nil
	}
	raw, readErr := io.ReadAll(io.LimitReader(stdout, MaxCLIOutput+1))
	if readErr != nil || len(raw) > MaxCLIOutput {
		cancel()
	}
	if err := cmd.Wait(); err != nil || ctx.Err() != nil || readErr != nil || len(raw) > MaxCLIOutput {
		return nil
	}
	return raw
}
