package kmods

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestKernelModuleEntryPointsRejectFictionalFeature(t *testing.T) {
	const feature = "synthetic-option"
	const wantVerified = false

	assert.Same(t, ErrModuleNotLoadable, Load(t.Context(), "", feature))
	verified, err := Autoload(t.Context(), "", feature)
	assert.Equal(t, wantVerified, verified)
	assert.Same(t, ErrModuleNotLoadable, err)
}
