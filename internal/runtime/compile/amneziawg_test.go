package compile

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/option"
	sjson "github.com/sagernet/sing/common/json"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
)

const compileAWGProfile = "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.0.0.2/32, 2001:db8::2/128\nDNS = 9.9.9.9\nMTU = 1280\nJc = 3\nJmin = 50\nJmax = 100\nS1 = 12\nS2 = 12\nS3 = 12\nS4 = 12\nH1 = 100-110\nH2 = 200\nH3 = 300\nH4 = 400\nI1 = <b 0xAbCd><r 12>\nHeaderProtectionKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nContentPaddingAddition = 0-10\nRandomTrailers = true\nDisableCookies = true\nRekeyAfterTime = 100-120\nRekeyTimeout = 3-7\nRejectAfterTime = 150-180\nKeepaliveTimeout = 5-15\nMaxHandshakeAttempts = 15-20\n[Peer]\nPublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nPresharedKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nEndpoint = [2001:db8::1]:51820\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25-35\n"

func TestAmneziaWGCompilerPreservesConsumerValues(t *testing.T) {
	c := &model.Config{Connections: []model.Connection{{ID: "awg-stable", Type: model.ConnAmneziaWG, AmneziaWG: compileAWGProfile}}}
	out, err := connections(c)
	require.NoError(t, err)
	require.Empty(t, out.outbounds, "incorrect endpoint placement: %#v", out)
	require.Len(t, out.endpoints, 1, "incorrect endpoint placement: %#v", out)
	assert.Equal(t, "2001:db8::1", out.hosts["awg-stable"], "IPv6 peer must be tracked without an IPv4 bypass: %#v", out)
	assert.Empty(t, out.servers, "IPv6 peer must be tracked without an IPv4 bypass: %#v", out)
	raw, err := json.Marshal(map[string]any{"endpoints": out.endpoints})
	require.NoError(t, err)
	options, err := sjson.UnmarshalExtendedContext[option.Options](engine.Context(context.Background()), raw)
	require.NoError(t, err, "consumer rejected endpoint")
	require.Len(t, options.Endpoints, 1, "stable tag lost")
	require.Equal(t, "awg-stable", options.Endpoints[0].Tag, "stable tag lost")
	wg, ok := options.Endpoints[0].Options.(*option.WireGuardEndpointOptions)
	require.True(t, ok)
	assert.Equal(t, uint32(3), wg.Jc)
	assert.Equal(t, uint32(12), wg.S4)
	assert.Equal(t, "100-110", string(wg.H1))
	assert.Equal(t, "<b 0xAbCd><r 12>", wg.I1)
	assert.Equal(t, "0-10", string(wg.ContentPaddingAddition))
	assert.True(t, wg.RandomTrailers)
	assert.True(t, wg.DisableCookies)
	assert.NotEmpty(t, wg.HeaderProtectionKey)
	assert.Equal(t, "100-120", string(wg.RekeyAfterTime))
	assert.Equal(t, "3-7", string(wg.RekeyTimeout))
	assert.Equal(t, "150-180", string(wg.RejectAfterTime))
	assert.Equal(t, "5-15", string(wg.KeepaliveTimeout))
	assert.Equal(t, "15-20", string(wg.MaxHandshakeAttempts))
	assert.Equal(t, uint32(1280), wg.MTU)
	assert.Len(t, wg.Address, 2)
	require.Len(t, wg.Peers, 1)
	assert.NotEmpty(t, wg.Peers[0].PreSharedKey)
	assert.Len(t, wg.Peers[0].AllowedIPs, 2)
	assert.Equal(t, "25-35", string(wg.Peers[0].PersistentKeepaliveInterval))
	assert.NotContains(t, string(raw), "9.9.9.9", "profile metadata/text leaked into endpoint")
	assert.NotContains(t, string(raw), "[Interface]", "profile metadata/text leaked into endpoint")
	assert.Equal(t, compileAWGProfile, c.Connections[0].AmneziaWG, "compiler mutated profile")
}

func TestTunnelRuntimeLimitsWireGuardReceiveBatch(t *testing.T) {
	for _, c := range []model.Connection{
		{ID: "awg", Type: model.ConnAmneziaWG, AmneziaWG: compileAWGProfile},
		{ID: "wg", Type: model.ConnSingBox, Endpoint: map[string]any{"type": "wireguard"}},
	} {
		cfg := &model.Config{Connections: []model.Connection{c}}
		cfg.Defaults()
		out, err := Compile(Input{Config: cfg, RuleSetDir: t.TempDir()})
		require.NoError(t, err)
		options, err := sjson.UnmarshalExtendedContext[option.Options](engine.Context(context.Background()), out.SingBox)
		require.NoError(t, err, "%s: engine rejected configuration", c.ID)
		require.NotNil(t, options.LX, "%s: engine did not receive the 32-datagram limit", c.ID)
		require.NotNil(t, options.LX.WG, "%s: engine did not receive the 32-datagram limit", c.ID)
		require.NotNil(t, options.LX.WG.Buffers, "%s: engine did not receive the 32-datagram limit", c.ID)
		require.NotNil(t, options.LX.WG.Buffers.ReadDatagramCount, "%s: engine did not receive the 32-datagram limit", c.ID)
		assert.Equal(t, 32, *options.LX.WG.Buffers.ReadDatagramCount, "%s: engine did not receive the 32-datagram limit", c.ID)
	}
}

func TestAmneziaWGCompilerRejectsInvalidProfile(t *testing.T) {
	for _, profile := range []string{"", strings.Replace(compileAWGProfile, "Jc = 3", "Jc = -1", 1), compileAWGProfile + "[Peer]\n", strings.Replace(compileAWGProfile, "MTU = 1280", "PostUp = PRIVATE-hook", 1)} {
		_, err := connections(&model.Config{Connections: []model.Connection{{ID: "bad-awg", Type: model.ConnAmneziaWG, AmneziaWG: profile}}})
		require.ErrorContains(t, err, `connection "bad-awg"`)
		assert.NotContains(t, err.Error(), "PRIVATE-hook", "error leaked profile")
	}
}

func TestAmneziaWGCompilerCollectsHostnameAndIPv4(t *testing.T) {
	for _, host := range []string{"vpn.example", "203.0.113.9"} {
		profile := strings.Replace(compileAWGProfile, "[2001:db8::1]", host, 1)
		out, err := connections(&model.Config{Connections: []model.Connection{{ID: "awg", Type: model.ConnAmneziaWG, AmneziaWG: profile}}})
		require.NoError(t, err)
		assert.Equal(t, host, out.hosts["awg"], "hostname not collected")
		if host == "203.0.113.9" {
			require.Len(t, out.servers, 1, "IPv4 bypass not collected")
			assert.Equal(t, host, out.servers[0].String(), "IPv4 bypass not collected")
		}
	}
}
