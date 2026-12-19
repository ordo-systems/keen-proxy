package compile

import (
	"errors"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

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
	if err != nil {
		t.Fatal(err)
	}
	wantTags := []string{"member", "keenproxy-subscription-egress-member-2", "keenproxy-subscription-egress-member",
		"member-2", "keenproxy-subscription-egress-member-2-1"}
	var tags []string
	for _, o := range out.outbounds {
		tag, _ := o["tag"].(string)
		tags = append(tags, tag)
	}
	if !slices.Equal(tags, wantTags) {
		t.Fatalf("outbound tags = %v, want %v", tags, wantTags)
	}
	for _, i := range []int{0, 3} {
		if got := out.outbounds[i]["detour"]; got != wantTags[i+1] {
			t.Errorf("%s detour = %v, want %s", wantTags[i], got, wantTags[i+1])
		}
	}
	wantEgress := obj{
		"type": "subscription-egress", "tag": "keenproxy-subscription-egress-member-2",
		"lan_interfaces": []string{"br-lan", "br-guest"}, "connect_timeout": "3s", "tcp_fast_open": true,
		"tcp_multi_path": true, "udp_fragment": false, "domain_strategy": "prefer_ipv4",
	}
	if !reflect.DeepEqual(out.outbounds[1], wantEgress) {
		t.Errorf("egress = %#v, want %#v", out.outbounds[1], wantEgress)
	}
	wantHosts := map[string]string{
		"member": "203.0.113.31", "keenproxy-subscription-egress-member": "203.0.113.32", "member-2": "203.0.113.33",
	}
	if !maps.Equal(out.hosts, wantHosts) || !slices.Equal(out.servers, []netip.Addr{netip.MustParseAddr("203.0.113.32")}) {
		t.Errorf("unexpected hosts or firewall exemptions: %v / %v", out.hosts, out.servers)
	}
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
	if err != nil {
		t.Fatal(err)
	}
	if out.outbounds != nil || len(out.endpoints) != 1 || out.endpoints[0]["tag"] != "raw" {
		t.Fatalf("expected a single endpoint and no outbounds: %+v", out)
	}
	if got := out.hosts["raw"]; got != "peer.example" {
		t.Errorf("country lookup host = %q, want first peer", got)
	}
	wantServers := []netip.Addr{
		netip.MustParseAddr("203.0.113.11"), netip.MustParseAddr("203.0.113.12"), netip.MustParseAddr("203.0.113.11"),
	}
	if !slices.Equal(out.servers, wantServers) {
		t.Errorf("exemptions = %v, want %v in peer order", out.servers, wantServers)
	}
	if _, tagged := endpoint["tag"]; tagged {
		t.Error("compilation changed the configured endpoint")
	}
}

func TestConnectionGraphRouterBlockInventory(t *testing.T) {
	cfg := &model.Config{Connections: []model.Connection{
		detourWireGuard("inner", "203.0.113.42:51820", "router"),
		{ID: "router", Type: model.ConnSingBox, Disabled: true, Fallback: model.TargetDirect,
			Outbound: obj{"type": "direct", "bind_interface": "wg-router"}},
	}}
	cfg.Defaults()
	out, err := Compile(Input{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	if !out.BlockedRouterTransports || out.ServerHosts["inner"] != "203.0.113.42" || hasBypass(out, "203.0.113.42") {
		t.Fatalf("runtime lost block status, inner host, or isolation: %t / %v / %v",
			out.BlockedRouterTransports, out.ServerHosts, out.Plan.Bypass)
	}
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
	if !errors.As(err, &rejected) || RejectedSavedConnection(err) != rejected || !strings.Contains(err.Error(), `connection "broken"`) ||
		!strings.Contains(err.Error(), "refresh the subscription") || strings.Contains(err.Error(), "test-only") {
		t.Fatalf("expected a safe subscription repair error, got %v", err)
	}
	if !out.blockedDetour || out.endpoints != nil || out.servers != nil ||
		!maps.Equal(out.hosts, map[string]string{"inner": "203.0.113.52"}) ||
		len(out.outbounds) != 1 || out.outbounds[0]["tag"] != "inner" || out.outbounds[0]["detour"] != "block" {
		t.Fatalf("error should return only the preceding graph, without finalization: %+v", out)
	}
	raw, err := ConnectionValidationConfig(cfg)
	if raw != nil || RejectedSavedConnection(err) == nil {
		t.Fatalf("validation published a graph or lost the rejection: %s / %v", raw, err)
	}
}
