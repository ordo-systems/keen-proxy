package engine

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRestartGateDefersWhenTrafficAppears(t *testing.T) {
	var core Engine
	t.Cleanup(func() { _ = core.Close() })
	raw := func(tag string) []byte {
		return []byte(`{"log":{"disabled":true},"outbounds":[{"type":"direct","tag":"` + tag + `"}]}`)
	}
	_, err := core.Apply(raw("first"))
	require.NoError(t, err)
	// A busy gate leaves the old core running and does not start a replacement.
	gated := WithRestartGate(context.Background(), func() bool { return false })
	_, err = core.ApplyCtx(gated, raw("second"))
	require.ErrorIs(t, err, ErrRestartDeferred, "busy gate must defer the restart")
	_, _, ok := core.Outbound("first")
	assert.True(t, ok, "deferred restart closed the old instance")
	_, _, ok = core.Outbound("second")
	assert.False(t, ok, "deferred restart started the new instance")
	// An idle gate lets the same swap proceed.
	idle := WithRestartGate(context.Background(), func() bool { return true })
	restarted, err := core.ApplyCtx(idle, raw("second"))
	require.NoError(t, err, "idle gate must allow the restart")
	require.True(t, restarted, "idle gate must allow the restart")
	_, _, ok = core.Outbound("second")
	assert.True(t, ok, "new instance missing after gated restart")
	// Identical bytes never restart, even with a busy gate.
	restarted, err = core.ApplyCtx(gated, raw("second"))
	require.NoError(t, err, "unchanged config must not restart")
	require.False(t, restarted, "unchanged config must not restart")
}
