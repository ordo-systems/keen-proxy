package engine

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/fakeip"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
)

func TestFakeIPCoreReplacementAndRestart(t *testing.T) {
	cfg := &model.Config{
		Intercept: model.Intercept{Mode: model.InterceptTProxy},
		Groups:    []model.Group{{Name: "Selected", Target: model.TargetDirect, FakeIP: true}},
	}
	cfg.Defaults()
	ruleSets := t.TempDir()
	config := func(names ...string) []byte {
		t.Helper()
		cfg.Groups[0].Entries = names
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}
		out, err := compile.Compile(compile.Input{Config: cfg, RuleSetDir: ruleSets})
		if err != nil {
			t.Fatal(err)
		}
		for name, content := range out.RuleSets {
			if err := os.WriteFile(filepath.Join(ruleSets, name), content, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		// Check real inbounds during construction; binding transparent
		// sockets and packet checks require the Linux namespace fixture.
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
		return payload
	}
	payload := config("first.test", "persistent.test")
	if !bytes.Equal(payload, config("first.test", "persistent.test")) {
		t.Fatal("identical configuration did not compile deterministically")
	}
	opt := FakeIPRuntime{Path: filepath.Join(t.TempDir(), "fake-ip.db")}
	book, err := fakeip.Open(opt.Path)
	if err != nil {
		t.Fatal(err)
	}
	history := make([]string, fakeip.MaxMappings-3)
	for i := range history {
		history[i] = fmt.Sprintf("previous-%d.test", i)
	}
	if _, err := book.Provision(history); err != nil {
		t.Fatal(err)
	}
	if err := book.Close(); err != nil {
		t.Fatal(err)
	}
	core := &Engine{FakeIPRuntime: opt}
	activate := func(e *Engine) func(string) (netip.Addr, bool) {
		t.Helper()
		get, err := e.ProvisionFakeIP(e.Generation())
		if err != nil {
			t.Fatal(err)
		}
		return get
	}
	t.Cleanup(func() { _ = core.Close() })
	if _, err := core.Apply(payload); err != nil {
		t.Fatal(err)
	}
	old := activate(core)
	a, ok := old("first.test")
	if !ok || !fakeip.Prefix.Contains(a) {
		t.Fatalf("first address: %v, %t", a, ok)
	}
	if addr, ok := old("sub.first.test"); ok || addr.IsValid() {
		t.Fatalf("unselected descendant had an address: %s", addr)
	}
	if err := core.CheckExistingFakeIPCapacity([]string{"never.test", "too-many.test"}); !errors.Is(err, fakeip.ErrExhausted) {
		t.Fatalf("expected early capacity rejection, got %v", err)
	}
	if got, ok := old("first.test"); !ok || got != a {
		t.Fatalf("early rejection disturbed the live generation: %s, %t", got, ok)
	}
	// Only one slot remains. A failed start must not publish that partial
	// generation or consume its remaining slot; the daemon restarts the
	// previous payload on this error.
	if _, err := core.Apply(config("never.test", "too-many.test")); !errors.Is(err, fakeip.ErrExhausted) {
		t.Fatalf("expected rejected generation with exhausted capacity, got %v", err)
	}
	if _, err := core.ProvisionFakeIP(core.Generation()); !errors.Is(err, ErrFakeIPStore) {
		t.Fatal("failed start left a provisionable generation")
	}
	// This start passes capacity preflight but is abandoned before the
	// daemon commits it. The last slot must remain unused.
	if _, err := core.Apply(config("abandoned.test")); err != nil {
		t.Fatal(err)
	}
	if _, err := core.Apply(payload); err != nil {
		t.Fatal(err)
	}
	if got, ok := activate(core)("first.test"); !ok || got != a {
		t.Fatalf("restored generation has different address: %s, %t", got, ok)
	}
	next := config("persistent.test", "second.test")
	if _, err := core.Apply(next); err != nil {
		t.Fatal(err)
	}
	current := activate(core)
	if _, ok := current("first.test"); ok {
		t.Fatal("removed name remains eligible")
	}
	if _, ok := old("first.test"); ok {
		t.Fatal("retired generation still serves a preprovisioned name")
	}
	if err := core.Close(); err != nil {
		t.Fatal(err)
	}
	fresh := &Engine{FakeIPRuntime: opt}
	t.Cleanup(func() { _ = fresh.Close() })
	mark := time.Unix(1_700_000_000, 0)
	if err := os.Chtimes(opt.Path, mark, mark); err != nil {
		t.Fatal(err)
	}
	if _, err := fresh.Apply(next); err != nil {
		t.Fatal(err)
	}
	if restarted, err := fresh.Apply(next); err != nil || restarted {
		t.Fatalf("no-op apply restarted core: %t, %v", restarted, err)
	}
	persisted := activate(fresh)
	info, err := os.Stat(opt.Path)
	if err != nil {
		t.Fatal(err)
	}
	if !info.ModTime().Equal(mark) {
		t.Fatalf("restart or identical apply wrote the address book: mtime %v", info.ModTime())
	}
	if name, ok := fresh.Generation().state.fakeIP.Lookup(a); !ok || name != "first.test" {
		t.Fatalf("stored alias routes to %q (%t)", name, ok)
	}
	b, ok := persisted("second.test")
	if !ok || b == a || !fakeip.Prefix.Contains(b) {
		t.Fatalf("second address: %v, %t", b, ok)
	}
}
