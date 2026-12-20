package daemon

import (
	"fmt"
	"net"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
	"github.com/ordo-systems/keen-proxy/internal/testutil"
	"github.com/stretchr/testify/require"
)

func TestTCPRedirectApplyRestoresPreviousRangeOnConflict(t *testing.T) {
	ctx := t.Context()
	runner := &watchdogRunner{}
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), runner)
	t.Cleanup(d.shutdown)
	cfg := quietConfig(t)
	cfg.Networks = []model.Network{{Name: "LAN", CIDR: "192.0.2.0/24", Mode: model.ModeSplit}}
	require.NoError(t, d.Apply(ctx, cfg))

	base, sockets := testutil.ReserveTCPRange(t, 32)
	testutil.CloseTCPRange(sockets[:31])
	draft := d.Config()
	draft.Intercept.TCPPort = uint16(base)
	err := d.Apply(ctx, draft)
	var bindErr *engine.TCPListenerStartError
	require.ErrorAs(t, err, &bindErr, "want Apply to fail on occupied end port %d", base+31)
	require.Equal(t, uint16(base+31), bindErr.Port, "want Apply to fail on occupied end port %d", base+31)
	require.ErrorIs(t, err, syscall.EADDRINUSE, "want Apply to fail on occupied end port %d", base+31)
	old := cfg.Intercept.TCPPort
	require.Equal(t, old, d.Config().Intercept.TCPPort, "failed Apply did not restore the previous configuration and firewall:\n%s", runner.restoreInput)
	require.True(t, d.Status(ctx).Firewall, "failed Apply did not restore the previous configuration and firewall:\n%s", runner.restoreInput)
	require.Contains(t, runner.restoreInput, fmt.Sprintf("--to-ports %d-%d\n", old, old+31), "failed Apply did not restore the previous configuration and firewall")
	// The old last port is listening again, while the partially bound draft
	// range has been released before rollback finishes.
	probe, err := net.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", old+31))
	if err == nil {
		probe.Close()
		require.FailNow(t, "previous range end is no longer bound")
	}
	require.ErrorIs(t, err, syscall.EADDRINUSE)
	for port := base; port < base+31; port++ {
		ln, err := net.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", port))
		require.NoError(t, err, "failed Apply left draft TCP port %d bound", port)
		ln.Close()
	}
}
