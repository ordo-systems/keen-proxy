package daemon

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
)

func TestLoadKernelModuleRejectsFictionalFeature(t *testing.T) {
	d := &Daemon{}
	require.Same(t, kmods.ErrModuleNotLoadable, d.LoadKernelModule(t.Context(), "synthetic-unsupported-feature"))
}
