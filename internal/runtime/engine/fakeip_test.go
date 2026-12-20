package engine

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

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
		require.NoError(t, cfg.Validate())
		out, err := compile.Compile(compile.Input{Config: cfg, RuleSetDir: ruleSets})
		require.NoError(t, err)
		for name, content := range out.RuleSets {
			require.NoError(t, os.WriteFile(filepath.Join(ruleSets, name), content, 0o600))
		}
		// Check real inbounds during construction; binding transparent
		// sockets and packet checks require the Linux namespace fixture.
		require.NoError(t, Validate(t.Context(), out.SingBox))
		var raw map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(out.SingBox, &raw))
		delete(raw, "inbounds")
		payload, err := json.Marshal(raw)
		require.NoError(t, err)
		return payload
	}
	payload := config("first.test", "persistent.test")
	require.Equal(t, payload, config("first.test", "persistent.test"), "identical configuration did not compile deterministically")
	opt := FakeIPRuntime{Path: filepath.Join(t.TempDir(), "fake-ip.db")}
	book, err := fakeip.Open(opt.Path)
	require.NoError(t, err)
	history := make([]string, fakeip.MaxMappings-3)
	for i := range history {
		history[i] = fmt.Sprintf("previous-%d.test", i)
	}
	_, err = book.Provision(history)
	require.NoError(t, err)
	require.NoError(t, book.Close())
	core := &Engine{FakeIPRuntime: opt}
	activate := func(e *Engine) func(string) (netip.Addr, bool) {
		t.Helper()
		get, err := e.ProvisionFakeIP(e.Generation())
		require.NoError(t, err)
		return get
	}
	t.Cleanup(func() { _ = core.Close() })
	_, err = core.Apply(payload)
	require.NoError(t, err)
	old := activate(core)
	a, ok := old("first.test")
	require.True(t, ok, "first address: %v", a)
	require.True(t, fakeip.Prefix.Contains(a), "first address: %v", a)
	addr, ok := old("sub.first.test")
	require.False(t, ok, "unselected descendant had an address: %s", addr)
	require.False(t, addr.IsValid(), "unselected descendant had an address: %s", addr)
	require.ErrorIs(t, core.CheckExistingFakeIPCapacity([]string{"never.test", "too-many.test"}), fakeip.ErrExhausted, "expected early capacity rejection")
	got, ok := old("first.test")
	require.True(t, ok, "early rejection disturbed the live generation: %s", got)
	require.Equal(t, a, got, "early rejection disturbed the live generation")
	// Only one slot remains. A failed start must not publish that partial
	// generation or consume its remaining slot; the daemon restarts the
	// previous payload on this error.
	_, err = core.Apply(config("never.test", "too-many.test"))
	require.ErrorIs(t, err, fakeip.ErrExhausted, "expected rejected generation with exhausted capacity")
	_, err = core.ProvisionFakeIP(core.Generation())
	require.ErrorIs(t, err, ErrFakeIPStore, "failed start left a provisionable generation")
	// This start passes capacity preflight but is abandoned before the
	// daemon commits it. The last slot must remain unused.
	_, err = core.Apply(config("abandoned.test"))
	require.NoError(t, err)
	_, err = core.Apply(payload)
	require.NoError(t, err)
	got, ok = activate(core)("first.test")
	require.True(t, ok, "restored generation has different address: %s", got)
	require.Equal(t, a, got, "restored generation has different address")
	next := config("persistent.test", "second.test")
	_, err = core.Apply(next)
	require.NoError(t, err)
	current := activate(core)
	_, ok = current("first.test")
	require.False(t, ok, "removed name remains eligible")
	_, ok = old("first.test")
	require.False(t, ok, "retired generation still serves a preprovisioned name")
	require.NoError(t, core.Close())
	fresh := &Engine{FakeIPRuntime: opt}
	t.Cleanup(func() { _ = fresh.Close() })
	mark := time.Unix(1_700_000_000, 0)
	require.NoError(t, os.Chtimes(opt.Path, mark, mark))
	_, err = fresh.Apply(next)
	require.NoError(t, err)
	restarted, err := fresh.Apply(next)
	require.NoError(t, err, "no-op apply restarted core")
	require.False(t, restarted, "no-op apply restarted core")
	persisted := activate(fresh)
	info, err := os.Stat(opt.Path)
	require.NoError(t, err)
	require.True(t, info.ModTime().Equal(mark), "restart or identical apply wrote the address book: mtime %v", info.ModTime())
	name, ok := fresh.Generation().state.fakeIP.Lookup(a)
	require.True(t, ok, "stored alias routes to %q", name)
	require.Equal(t, "first.test", name)
	b, ok := persisted("second.test")
	require.True(t, ok, "second address: %v", b)
	require.NotEqual(t, a, b, "second address: %v", b)
	require.True(t, fakeip.Prefix.Contains(b), "second address: %v", b)
}
