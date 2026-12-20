package kmods

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestKernelModuleEntryPointsRejectFictionalFeature(t *testing.T) {
	const feature = "synthetic-option"
	const wantVerified = false

	assert.ErrorIs(t, Load(t.Context(), "", feature), ErrModuleNotLoadable)
	verified, err := Autoload(t.Context(), "", feature)
	assert.Equal(t, wantVerified, verified)
	assert.ErrorIs(t, err, ErrModuleNotLoadable)
}
