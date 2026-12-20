package compile

import (
	"encoding/json"
	"net/netip"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
	"github.com/stretchr/testify/require"
)

func TestSubscriptionMemberUsesRestrictedDetour(t *testing.T) {
	cfg, err := model.Parse([]byte(subscriptionYAML("auto")))
	require.NoError(t, err)
	member := model.Connection{
		ID: "feed-member", Type: model.ConnSingBox, Subscription: "feed",
		Outbound: obj{
			"type": "vless", "server": "8.8.8.8", "server_port": 443,
			"uuid":   "11111111-2222-4444-8888-555555555555",
			"detour": "direct", "connect_timeout": "3s",
			"tls": obj{"enabled": true, "server_name": "sni.example"},
		},
	}
	standalone := model.Connection{
		ID: "keenproxy-subscription-egress-feed-member", Type: model.ConnLink,
		Link: "socks5://192.168.77.5:1080",
	}
	cfg.Connections = []model.Connection{member, standalone}
	out, err := Compile(Input{Config: cfg, RuleSetDir: "/var/keenproxy"})
	require.NoError(t, err)
	var doc obj
	require.NoError(t, json.Unmarshal(out.SingBox, &doc))
	o := outboundByTag(t, doc, member.ID)
	tag, ok := o["detour"].(string)
	require.True(t, ok, "expected compiler-owned detour, got %T", o["detour"])
	require.NotEmpty(t, tag, "expected compiler-owned detour")
	require.NotEqual(t, "direct", tag, "expected compiler-owned detour")
	require.NotEqual(t, standalone.ID, tag, "expected compiler-owned detour")
	require.Equal(t, "8.8.8.8", o["server"], "member server changed: %v", o)
	require.Equal(t, "sni.example", o["tls"].(obj)["server_name"], "member TLS settings changed: %v", o)
	egress := outboundByTag(t, doc, tag)
	require.Equal(t, "subscription-egress", egress["type"], "unexpected egress: %v", egress)
	require.Equal(t, "3s", egress["connect_timeout"], "unexpected egress: %v", egress)
	require.Nil(t, egress["detour"], "unexpected egress: %v", egress)
	local := outboundByTag(t, doc, standalone.ID)
	require.Nil(t, local["detour"], "standalone proxy unexpectedly changed: %v", local)
	require.Equal(t, "192.168.77.5", local["server"], "standalone proxy unexpectedly changed: %v", local)
	require.NotContains(t, out.Plan.Bypass, netip.MustParsePrefix("8.8.8.8/32"), "subscription host affected firewall policy")
	require.Equal(t, "8.8.8.8", out.ServerHosts[member.ID], "subscription host was lost from inventory: %v", out.ServerHosts)
	raw, err := ConnectionValidationConfig(cfg)
	require.NoError(t, err)
	require.NoError(t, engine.Validate(t.Context(), raw))
}

func TestSubscriptionMemberRejectsUnrestrictedOutbound(t *testing.T) {
	cfg := &model.Config{Connections: []model.Connection{{
		ID: "feed-member", Type: model.ConnSingBox, Subscription: "feed",
		Outbound: obj{"type": "direct"},
	}}}
	_, err := ConnectionValidationConfig(cfg)
	require.Error(t, err, "unrestricted subscription proxy accepted")
}

func TestSubscriptionMemberRejectsPersistedPortRangesOverBudget(t *testing.T) {
	cfg := &model.Config{Connections: []model.Connection{{
		ID: "feed-member", Type: model.ConnSingBox, Subscription: "feed",
		Outbound: obj{"type": "hysteria2", "server": "a.example", "server_ports": []string{"20000:20256"}},
	}}}
	_, err := ConnectionValidationConfig(cfg)
	require.Error(t, err, "oversized hopping profile reached the engine")
}
