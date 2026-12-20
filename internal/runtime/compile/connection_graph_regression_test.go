package compile

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestConnectionGraphSubscriptionEgressOrder(t *testing.T) {
	cfg := &model.Config{
		LAN:           model.LAN{Interface: "br-lan", AdditionalInterfaces: []string{"br-guest"}},
		Subscriptions: []model.Subscription{{ID: "feed"}, {ID: "paused", Disabled: true}},
		Connections: []model.Connection{
			{ID: "member", Type: model.ConnSingBox, Subscription: "feed", Outbound: obj{
				"type": "socks", "server": "203.0.113.31", "server_port": 1080,
				"connect_timeout": "3s", "tcp_fast_open": true, "tcp_multi_path": true,
				"udp_fragment": false, "domain_strategy": "prefer_ipv4",
			}},
			{ID: "keenproxy-subscription-egress-member", Type: model.ConnSingBox, Outbound: obj{"type": "http", "server": "203.0.113.32", "server_port": 3128}},
			{ID: "keenproxy-subscription-egress-member-1", Type: model.ConnLink, Link: "invalid", Subscription: "paused"},
			{ID: "member-2", Type: model.ConnLink, Link: "socks5://203.0.113.33:1080", Subscription: "feed"},
		},
	}
	out, err := connections(cfg)
	require.NoError(t, err)
	wantTags := []string{"member", "keenproxy-subscription-egress-member-2", "keenproxy-subscription-egress-member",
		"member-2", "keenproxy-subscription-egress-member-2-1"}
	var tags []string
	for _, o := range out.outbounds {
		tag, _ := o["tag"].(string)
		tags = append(tags, tag)
	}
	require.Equal(t, wantTags, tags)
	for _, i := range []int{0, 3} {
		assert.Equal(t, wantTags[i+1], out.outbounds[i]["detour"], "%s detour", wantTags[i])
	}
	wantEgress := obj{
		"type": "subscription-egress", "tag": "keenproxy-subscription-egress-member-2",
		"lan_interfaces": []string{"br-lan", "br-guest"}, "connect_timeout": "3s", "tcp_fast_open": true,
		"tcp_multi_path": true, "udp_fragment": false, "domain_strategy": "prefer_ipv4",
	}
	assert.Equal(t, wantEgress, out.outbounds[1])
	wantHosts := map[string]string{
		"member": "203.0.113.31", "keenproxy-subscription-egress-member": "203.0.113.32", "member-2": "203.0.113.33",
	}
	assert.Equal(t, wantHosts, out.hosts)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("203.0.113.32")}, out.servers)
}

func TestConnectionGraphRawPeerInventory(t *testing.T) {
	endpoint := obj{
		"type": "wireguard",
		"peers": []any{
			obj{"address": "peer.example"},
			obj{"address": "::ffff:203.0.113.11"},
			obj{"address": "2001:db8::1"},
			obj{"address": "203.0.113.12"},
			obj{"address": "203.0.113.11"},
		},
	}
	out, err := connections(&model.Config{
		Connections: []model.Connection{{ID: "raw", Type: model.ConnSingBox, Endpoint: endpoint}},
	})
	require.NoError(t, err)
	require.Nil(t, out.outbounds, "expected a single endpoint and no outbounds: %+v", out)
	require.Len(t, out.endpoints, 1, "expected a single endpoint and no outbounds: %+v", out)
	require.Equal(t, "raw", out.endpoints[0]["tag"], "expected a single endpoint and no outbounds: %+v", out)
	assert.Equal(t, "peer.example", out.hosts["raw"], "country lookup host should be first peer")
	wantServers := []netip.Addr{
		netip.MustParseAddr("203.0.113.11"), netip.MustParseAddr("203.0.113.12"), netip.MustParseAddr("203.0.113.11"),
	}
	assert.Equal(t, wantServers, out.servers, "exemptions should be in peer order")
	assert.NotContains(t, endpoint, "tag", "compilation changed the configured endpoint")
}

func TestConnectionGraphRouterBlockInventory(t *testing.T) {
	cfg := &model.Config{Connections: []model.Connection{
		detourWireGuard("inner", "203.0.113.42:51820", "router"),
		{ID: "router", Type: model.ConnSingBox, Disabled: true, Fallback: model.TargetDirect,
			Outbound: obj{"type": "direct", "bind_interface": "wg-router"}},
	}}
	cfg.Defaults()
	out, err := Compile(Input{Config: cfg})
	require.NoError(t, err)
	assert.True(t, out.BlockedRouterTransports)
	assert.Equal(t, "203.0.113.42", out.ServerHosts["inner"])
	assert.False(t, hasBypass(out, "203.0.113.42"))
}

func TestConnectionGraphTLSFailurePreservesPrefix(t *testing.T) {
	carrier := detourWireGuard("native", "203.0.113.51:51820", "")
	carrier.Disabled = true
	cfg := &model.Config{Connections: []model.Connection{
		carrier,
		detourVLESSRaw("inner", "203.0.113.52", "native"),
		{ID: "broken", Type: model.ConnLink, Subscription: "feed", Link: "anytls://test-only@proxy.example:443?security=none"},
		{ID: "later", Type: model.ConnLink, Link: "socks5://203.0.113.53:1080"},
	}}
	out, err := connections(cfg)
	var rejected *linkTLSError
	require.ErrorAs(t, err, &rejected, "expected a safe subscription repair error")
	require.Equal(t, rejected, RejectedSavedConnection(err))
	require.ErrorContains(t, err, `connection "broken"`)
	require.ErrorContains(t, err, "refresh the subscription")
	assert.NotContains(t, err.Error(), "test-only")
	assert.True(t, out.blockedDetour, "error should return only the preceding graph, without finalization")
	assert.Nil(t, out.endpoints)
	assert.Nil(t, out.servers)
	assert.Equal(t, map[string]string{"inner": "203.0.113.52"}, out.hosts)
	require.Len(t, out.outbounds, 1)
	assert.Equal(t, "inner", out.outbounds[0]["tag"])
	assert.Equal(t, "block", out.outbounds[0]["detour"])
	raw, err := ConnectionValidationConfig(cfg)
	assert.Nil(t, raw, "validation published a graph")
	assert.NotNil(t, RejectedSavedConnection(err), "validation lost the rejection")
}
