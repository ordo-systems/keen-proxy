package daemon

import (
	"bytes"
	"context"
	"log/slog"
	"path/filepath"
	"slices"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
)

func TestKernelModuleAutoloadUnsupportedRegression(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	writeAutoloadFixture(t, path+".autoload-guard", "")
	writeAutoloadFixture(t, path+".autoload-tproxy", "")

	var logs bytes.Buffer
	t.Cleanup(func() {
		if t.Failed() && logs.Len() > 0 {
			t.Logf("autoload diagnostics:\n%s", logs.String())
		}
	})
	var calls []string
	d := newModuleAutoloadEntryDaemon(t, path)
	d.log = slog.New(slog.NewTextHandler(&logs, nil))
	d.moduleAutoload = func(_ context.Context, feature string) (bool, error) {
		calls = append(calls, feature)
		return false, netfilter.ErrModuleAutoloadUnsupported
	}
	d.mu.Lock()
	enrolled, err := d.autoloadKernelModulesLocked(t.Context())
	d.mu.Unlock()

	if want := []string{"guard", "tproxy"}; !slices.Equal(calls, want) {
		t.Errorf("autoload callback order = %q, want %q", calls, want)
	}
	if enrolled || err != nil {
		t.Errorf("autoload with unsupported loader = (%t, %v), want (false, nil)", enrolled, err)
	}
}
