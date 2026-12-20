package daemon

import (
	"bytes"
	"context"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
	"github.com/stretchr/testify/assert"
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
		return false, kmods.ErrModuleAutoloadUnsupported
	}
	d.mu.Lock()
	enrolled, err := d.autoloadKernelModulesLocked(t.Context())
	d.mu.Unlock()

	assert.Equal(t, []string{"guard", "tproxy"}, calls, "autoload callback order")
	assert.False(t, enrolled, "autoload with unsupported loader enrolled")
	assert.NoError(t, err, "autoload with unsupported loader")
}
