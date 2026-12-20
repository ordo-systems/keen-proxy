package engine

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOutboundAtTracksEngineGeneration(t *testing.T) {
	var e Engine
	const tag = "scoped-dns"
	raw := []byte(`{"log":{"disabled":true},"outbounds":[{"type":"direct","tag":"scoped-dns"}]}`)
	require.True(t, e.Generation() == (Generation{}), "an idle engine has a generation")
	_, err := e.Apply(raw)
	require.NoError(t, err)
	t.Cleanup(func() { _ = e.Close() })
	old := e.Generation()
	oldOutbound, oldCtx, ok := e.OutboundAt(tag, old)
	require.True(t, ok, "the captured generation cannot dial its own outbound")
	require.NoError(t, oldCtx.Err(), "the captured generation cannot dial its own outbound")
	out, ctx, ok := e.OutboundAt(tag, Generation{})
	require.False(t, ok, "a missing generation acquired a running outbound")
	require.True(t, out == nil, "a missing generation acquired a running outbound")
	require.True(t, ctx == nil, "a missing generation acquired a running outbound")
	restarted, err := e.Apply(raw)
	require.NoError(t, err, "unchanged settings replaced the generation")
	require.False(t, restarted, "unchanged settings replaced the generation")
	require.True(t, e.Generation() == old, "unchanged settings replaced the generation")
	forced := WithForcedRestart(t.Context())
	rejected := errors.New("reject preparation")
	_, err = e.ApplyPrepared(forced, raw, func() error { return rejected })
	require.ErrorIs(t, err, rejected, "rejected preparation replaced the generation")
	require.True(t, e.Generation() == old, "rejected preparation replaced the generation")
	var duringPrepare Generation
	restarted, err = e.ApplyPrepared(forced, raw, func() error {
		duringPrepare = e.Generation()
		return nil
	})
	require.NoError(t, err, "forced restart")
	require.True(t, restarted, "forced restart")
	require.True(t, duringPrepare == old, "restart did not keep the old generation until swap and cancel it afterwards")
	require.Same(t, context.Canceled, oldCtx.Err(), "restart did not keep the old generation until swap and cancel it afterwards")
	out, ctx, ok = e.OutboundAt(tag, old)
	require.False(t, ok, "the old generation acquired a replacement with the same tag")
	require.True(t, out == nil, "the old generation acquired a replacement with the same tag")
	require.True(t, ctx == nil, "the old generation acquired a replacement with the same tag")
	fresh := e.Generation()
	out, ctx, ok = e.OutboundAt(tag, fresh)
	require.True(t, ok, "the new generation did not acquire the new running outbound")
	require.NotSame(t, oldOutbound, out, "the new generation did not acquire the new running outbound")
	require.NoError(t, ctx.Err(), "the new generation did not acquire the new running outbound")
	require.NoError(t, e.Close())
	require.True(t, e.Generation() == (Generation{}), "closing the engine left a published generation")
}
