package daemon

import (
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/testutil"
)

func TestTCPRedirectApplyRestoresPreviousRangeOnConflict(t *testing.T) {
	ctx := t.Context()
	runner := &watchdogRunner{}
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), runner)
	t.Cleanup(d.shutdown)
	cfg := quietConfig(t)
	cfg.Networks = []model.Network{{Name: "LAN", CIDR: "192.0.2.0/24", Mode: model.ModeSplit}}
	if err := d.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}

	base, sockets := testutil.ReserveTCPRange(t, 32)
	testutil.CloseTCPRange(sockets[:31])
	draft := d.Config()
	draft.Intercept.TCPPort = uint16(base)
	err := d.Apply(ctx, draft)
	var bindErr *engine.TCPListenerStartError
	if !errors.As(err, &bindErr) || bindErr.Port != uint16(base+31) || !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("want Apply to fail on occupied end port %d, got %v", base+31, err)
	}
	old := cfg.Intercept.TCPPort
	if d.Config().Intercept.TCPPort != old || !d.Status(ctx).Firewall ||
		!strings.Contains(runner.restoreInput, fmt.Sprintf("--to-ports %d-%d\n", old, old+31)) {
		t.Fatalf("failed Apply did not restore the previous configuration and firewall:\n%s", runner.restoreInput)
	}
	// The old last port is listening again, while the partially bound draft
	// range has been released before rollback finishes.
	probe, err := net.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", old+31))
	if err == nil {
		probe.Close()
		t.Fatal("previous range end is no longer bound")
	}
	if !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatal(err)
	}
	for port := base; port < base+31; port++ {
		ln, err := net.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", port))
		if err != nil {
			t.Fatalf("failed Apply left draft TCP port %d bound: %v", port, err)
		}
		ln.Close()
	}
}
