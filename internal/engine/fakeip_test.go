package engine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/compile"
	"github.com/ordo-systems/keen-proxy/internal/fakeip"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

func TestFakeIPCoreReplacementAndRestart(t *testing.T) {
	cfg := &model.Config{DNS: model.DNS{FakeIP: true}, Intercept: model.Intercept{Mode: model.InterceptTProxy}}
	cfg.Defaults()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	ruleSets := t.TempDir()
	out, err := compile.Compile(compile.Input{Config: cfg, RuleSetDir: ruleSets})
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range out.RuleSets {
		if err := os.WriteFile(filepath.Join(ruleSets, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Verify the real compiled inbounds during construction, but reserve actual
	// transparent sockets and packet checks for the Linux namespace fixture.
	if err := Validate(t.Context(), out.SingBox); err != nil {
		t.Fatal(err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(out.SingBox, &raw); err != nil {
		t.Fatal(err)
	}
	delete(raw, "inbounds")
	payload, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	opt := FakeIPRuntime{Path: filepath.Join(t.TempDir(), "fake-ip.db")}
	core := &Engine{FakeIPRuntime: opt}
	t.Cleanup(func() { _ = core.Close() })
	if _, err := core.Apply(payload); err != nil {
		t.Fatal(err)
	}
	old := core.Generation()
	a, err := core.AllocateFakeIP(old, "first.test")
	if err != nil || !fakeip.Prefix.Contains(a) {
		t.Fatalf("first address: %v, %v", a, err)
	}
	if _, err := core.ApplyCtx(WithForcedRestart(t.Context()), payload); err != nil {
		t.Fatal(err)
	}
	if _, err := core.AllocateFakeIP(old, "retired.test"); err == nil {
		t.Fatal("retired generation still allocates")
	}
	if err := core.Close(); err != nil {
		t.Fatal(err)
	}
	fresh := &Engine{FakeIPRuntime: opt}
	t.Cleanup(func() { _ = fresh.Close() })
	if _, err := fresh.Apply(payload); err != nil {
		t.Fatal(err)
	}
	if name, ok := fresh.Generation().state.fakeIP.Lookup(a); !ok || name != "first.test" {
		t.Fatalf("stored alias routes to %q (%t)", name, ok)
	}
	b, err := fresh.AllocateFakeIP(fresh.Generation(), "second.test")
	if err != nil || b == a || !fakeip.Prefix.Contains(b) {
		t.Fatalf("second address: %v, %v", b, err)
	}
}
