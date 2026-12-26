package model

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLoopbackIngressDraftRequiresRedirect(t *testing.T) {
	const field = "lan.interface: loopback cannot be used with intercept.mode tproxy"
	loopback := func(mode InterceptMode) *Config {
		cfg := &Config{LAN: LAN{Interface: "lo"}, Intercept: Intercept{Mode: mode}}
		cfg.Defaults()
		return cfg
	}
	for _, mode := range []InterceptMode{"", InterceptRedirect} {
		require.NoError(t, loopback(mode).ValidateDraft(), "mode %q", mode)
	}

	cfg := loopback(InterceptTProxy)
	require.EqualError(t, cfg.ValidateDraft(), "invalid configuration:\n  "+field)
	require.EqualError(t, cfg.ValidateDraftAgainst(func() *Config { return loopback(InterceptTProxy) }),
		"invalid configuration:\n  "+field, "an unchanged saved configuration must not be exempt")

	// v1.2.2 could save this combination, so loading it must still succeed.
	raw, err := cfg.Marshal()
	require.NoError(t, err)
	_, err = Parse(raw)
	require.NoError(t, err)

	cfg.LAN.AdditionalInterfaces = []string{"br1"}
	err = cfg.ValidateDraft()
	require.ErrorContains(t, err, "lan.interface: cannot use loopback")
	require.NotContains(t, err.Error(), field, "duplicate diagnostic")
}
