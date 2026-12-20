package engine

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/option"
	sjson "github.com/sagernet/sing/common/json"
	"github.com/stretchr/testify/require"
)

func TestCoreDecodedJunkBudget(t *testing.T) {
	for _, raw := range []string{
		`{"endpoints":[{"type":"wireguard","tag":"raw","JC":256,"JMIN":65535,"JMAX":0}]}`,
		`{"endpoints":[{"type":"wireguard","tag":"raw","JC":256,"JMIN":65535}]}`,
		`{"endpoints":[{"type":"wireguard","tag":"raw","Jc":256,"jmax":4097}]}`,
	} {
		opts := decodeCore(t, raw)
		wg := wireGuardOptions(t, opts)
		require.Equal(t, uint32(256), wg.Jc, "core did not fold junk aliases: %s %#v", raw, wg)
		require.True(t, wg.Jmin == 65535 || wg.Jmax == 4097, "core did not fold junk aliases: %s %#v", raw, wg)
		require.ErrorContains(t, rejectEndpointJunk(opts), "junk packet burst", "decoded burst accepted: %s", raw)
		require.ErrorContains(t, Validate(context.Background(), []byte(raw)), "junk packet burst", "validation constructed or accepted burst: %s", raw)
	}
	opts := decodeCore(t, `{"endpoints":[{"type":"wireguard","tag":"raw","JC":256,"JMAX":4096}]}`)
	wg := wireGuardOptions(t, opts)
	require.Equal(t, uint32(256), wg.Jc, "core lost alias boundary: %#v", wg)
	require.Equal(t, uint32(4096), wg.Jmax, "core lost alias boundary: %#v", wg)
	require.Zero(t, wg.Jmin, "core lost alias boundary: %#v", wg)
	require.NoError(t, rejectEndpointJunk(opts))
	opts = decodeCore(t, `{"endpoints":[{"type":"wireguard","tag":"raw","JC":256,"JMIN":4096}]}`)
	wg = wireGuardOptions(t, opts)
	require.Zero(t, wg.Jmax, "omitted JMAX was not a zero default: %#v", wg)
	require.Equal(t, uint32(4096), wg.Jmin, "omitted JMAX was not a zero default: %#v", wg)
	require.NoError(t, rejectEndpointJunk(opts), "jmin at the payload cap with jmax omitted")
	_, err := decodeOptions(context.Background(), []byte(`{"endpoints":[{"type":"wireguard","tag":"plain"}]}`))
	require.NoError(t, err, "default sizes rejected")
}

func decodeCore(t *testing.T, raw string) option.Options {
	t.Helper()
	opts, err := sjson.UnmarshalExtendedContext[option.Options](Context(context.Background()), []byte(raw))
	require.NoError(t, err)
	return opts
}

func wireGuardOptions(t *testing.T, opts option.Options) *option.WireGuardEndpointOptions {
	t.Helper()
	wg, ok := opts.Endpoints[0].Options.(*option.WireGuardEndpointOptions)
	require.True(t, ok, "core did not decode a WireGuard endpoint: %#v", opts.Endpoints)
	require.NotNil(t, wg, "core did not decode a WireGuard endpoint: %#v", opts.Endpoints)
	return wg
}
