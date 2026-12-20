package compile

import (
	"net/netip"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/require"
)

func TestFakeIPFenceAndPoolConflictRequireActiveNames(t *testing.T) {
	cfg := &model.Config{
		Intercept: model.Intercept{Mode: model.InterceptTProxy},
		Groups:    []model.Group{{Name: "Manual", Target: model.TargetDirect, FakeIP: true, Entries: []string{"example.test", "192.0.2.0/24"}}},
	}
	cfg.Defaults()
	in := Input{Config: cfg, RuleSetDir: t.TempDir()}
	out, err := Compile(in)
	require.NoError(t, err, "active group did not reserve the pool")
	require.True(t, out.Plan.FakeIP, "active group did not reserve the pool")
	cfg.InterceptionBypass = []model.InterceptionBypass{{
		Name: "Overlap", Enabled: true, Sources: []string{"192.168.7.10"},
		Destinations: []string{"198.18.25.0/24"}, Protocols: []string{"tcp"},
	}}
	_, err = Compile(in)
	require.ErrorIs(t, err, ErrFakeIPPoolConflict, "active group accepted a bypass into the synthetic pool")
	cfg.InterceptionBypass = nil
	in.ProtectedPrefixes = []netip.Prefix{netip.MustParsePrefix("198.18.25.0/24")}
	_, err = Compile(in)
	require.ErrorIs(t, err, ErrFakeIPPoolConflict, "active group accepted protected range overlap")
	cfg.Groups[0].DisabledEntries = []string{"example.test"}
	out, err = Compile(in)
	require.NoError(t, err, "IP-only active entries reserved the pool")
	require.False(t, out.Plan.FakeIP, "IP-only active entries reserved the pool")
}
