package engine

import (
	"context"
	"errors"
	"testing"
)

func TestOutboundAtTracksEngineGeneration(t *testing.T) {
	var e Engine
	const tag = "scoped-dns"
	raw := []byte(`{"log":{"disabled":true},"outbounds":[{"type":"direct","tag":"scoped-dns"}]}`)
	if e.Generation() != (Generation{}) {
		t.Fatal("an idle engine has a generation")
	}
	if _, err := e.Apply(raw); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	old := e.Generation()
	oldOutbound, oldCtx, ok := e.OutboundAt(tag, old)
	if !ok || oldCtx.Err() != nil {
		t.Fatal("the captured generation cannot dial its own outbound")
	}
	if out, ctx, ok := e.OutboundAt(tag, Generation{}); ok || out != nil || ctx != nil {
		t.Fatal("a missing generation acquired a running outbound")
	}
	if restarted, err := e.Apply(raw); err != nil || restarted || e.Generation() != old {
		t.Fatalf("unchanged settings replaced the generation: restarted=%v, err=%v", restarted, err)
	}
	forced := WithForcedRestart(t.Context())
	rejected := errors.New("reject preparation")
	if _, err := e.ApplyPrepared(forced, raw, func() error { return rejected }); !errors.Is(err, rejected) || e.Generation() != old {
		t.Fatalf("rejected preparation replaced the generation: %v", err)
	}
	var duringPrepare Generation
	if restarted, err := e.ApplyPrepared(forced, raw, func() error {
		duringPrepare = e.Generation()
		return nil
	}); err != nil || !restarted {
		t.Fatalf("forced restart: restarted=%v, err=%v", restarted, err)
	}
	if duringPrepare != old || oldCtx.Err() != context.Canceled {
		t.Fatal("restart did not keep the old generation until swap and cancel it afterwards")
	}
	if out, ctx, ok := e.OutboundAt(tag, old); ok || out != nil || ctx != nil {
		t.Fatal("the old generation acquired a replacement with the same tag")
	}
	fresh := e.Generation()
	out, ctx, ok := e.OutboundAt(tag, fresh)
	if !ok || out == oldOutbound || ctx.Err() != nil {
		t.Fatal("the new generation did not acquire the new running outbound")
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if e.Generation() != (Generation{}) {
		t.Fatal("closing the engine left a published generation")
	}
}
