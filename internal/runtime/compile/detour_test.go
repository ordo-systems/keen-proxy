package compile

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
)

// Keys are valid base64 encodings of 32 zero bytes; no real secrets are needed.
const (
	detourWGKey     = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	detourVLESSUUID = "11111111-2222-4444-8888-555555555555"
)

func detourWireGuard(id, endpoint, detour string) model.Connection {
	return model.Connection{
		ID: id, Type: model.ConnWireGuard, Detour: detour,
		WireGuard: &model.WireGuard{
			PrivateKey: detourWGKey,
			Address:    []string{"10.13.13.2/32"},
			Peer: model.WGPeer{
				Endpoint:  endpoint,
				PublicKey: detourWGKey,
			},
		},
	}
}

// engineAWGProfile drops the all-zero HeaderProtectionKey that is valid for the
// parser but rejected by the native constructor.
var engineAWGProfile = strings.Replace(compileAWGProfile,
	"HeaderProtectionKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n", "", 1)

func detourAmneziaWG(id, host, detour string) model.Connection {
	return model.Connection{
		ID: id, Type: model.ConnAmneziaWG, Detour: detour,
		AmneziaWG: strings.Replace(engineAWGProfile, "[2001:db8::1]", host, 1),
	}
}

func detourVLESSLink(id, host, detour string) model.Connection {
	return model.Connection{
		ID: id, Type: model.ConnLink, Detour: detour,
		Link: "vless://" + detourVLESSUUID + "@" + host + ":443?security=tls&sni=edge.example",
	}
}

func detourVLESSRaw(id, host, detour string) model.Connection {
	return model.Connection{
		ID: id, Type: model.ConnSingBox, Detour: detour,
		Outbound: obj{
			"type": "vless", "server": host, "server_port": 443, "uuid": detourVLESSUUID,
			"tls": obj{"enabled": true, "server_name": "edge.example"},
		},
	}
}

// compileDetour runs the production path: defaults, model validation, compile.
func compileDetour(t *testing.T, connections ...model.Connection) (*model.Config, Output, obj) {
	t.Helper()
	cfg := &model.Config{Connections: connections}
	cfg.Defaults()
	require.NoError(t, cfg.Validate(), "model rejected the typed pair")
	out, err := Compile(Input{Config: cfg, RuleSetDir: t.TempDir()})
	require.NoError(t, err, "compile")
	var doc obj
	require.NoError(t, json.Unmarshal(out.SingBox, &doc))
	return cfg, out, doc
}

func endpointByTag(t *testing.T, doc obj, tag string) obj {
	t.Helper()
	endpoints, _ := doc["endpoints"].([]any)
	for _, value := range endpoints {
		ep := value.(obj)
		if ep["tag"] == tag {
			return ep
		}
	}
	require.Failf(t, "endpoint not found", "endpoint %q not found: %v", tag, doc["endpoints"])
	return nil
}

func hasEndpoint(doc obj, tag string) bool {
	endpoints, _ := doc["endpoints"].([]any)
	for _, value := range endpoints {
		if value.(obj)["tag"] == tag {
			return true
		}
	}
	return false
}

func hasBypass(out Output, host string) bool {
	prefix := netip.PrefixFrom(netip.MustParseAddr(host), 32)
	return slices.Contains(out.Plan.Bypass, prefix)
}

func bypassCount(out Output, host string) int {
	prefix := netip.PrefixFrom(netip.MustParseAddr(host), 32)
	count := 0
	for _, p := range out.Plan.Bypass {
		if p == prefix {
			count++
		}
	}
	return count
}

func blockOutbounds(t *testing.T, doc obj) int {
	t.Helper()
	count := 0
	for _, value := range doc["outbounds"].([]any) {
		if ob := value.(obj); ob["tag"] == model.TargetBlock {
			require.Equal(t, "block", ob["type"], "tag %q is not a block outbound: %v", model.TargetBlock, ob)
			count++
		}
	}
	return count
}

// Every supported source kind must carry its typed detour on the object that
// performs the dial: native endpoints for WireGuard/AmneziaWG, outbounds for
// VLESS. The carrier stays standalone and keeps its own WAN bypass.
func TestDetourNativeEndpointPairs(t *testing.T) {
	const carrierHost, sourceHost = "198.51.100.20", "203.0.113.10"
	carriers := map[string]model.Connection{
		"wireguard": detourWireGuard("carrier", carrierHost+":51820", ""),
		"amneziawg": detourAmneziaWG("carrier", carrierHost, ""),
	}
	sources := map[string]model.Connection{
		"wireguard":  detourWireGuard("edge", sourceHost+":443", "carrier"),
		"amneziawg":  detourAmneziaWG("edge", sourceHost, "carrier"),
		"vless link": detourVLESSLink("edge", sourceHost, "carrier"),
		"vless raw":  detourVLESSRaw("edge", sourceHost, "carrier"),
	}
	for carrierName, carrier := range carriers {
		for sourceName, source := range sources {
			t.Run(sourceName+" via "+carrierName, func(t *testing.T) {
				cfg, out, doc := compileDetour(t, source, carrier)
				assert.Nil(t, endpointByTag(t, doc, "carrier")["detour"], "standalone carrier gained a detour")
				switch source.Type {
				case model.ConnWireGuard, model.ConnAmneziaWG:
					assert.Equal(t, "carrier", endpointByTag(t, doc, "edge")["detour"], "native endpoint detour")
				default:
					assert.Equal(t, "carrier", outboundByTag(t, doc, "edge")["detour"], "outbound detour")
				}
				assert.Equal(t, sourceHost, out.ServerHosts["edge"], "server inventory lost a host")
				assert.Equal(t, carrierHost, out.ServerHosts["carrier"], "server inventory lost a host")
				assert.False(t, hasBypass(out, sourceHost), "nested peer %s reached the WAN bypass: %v", sourceHost, out.Plan.Bypass)
				assert.True(t, hasBypass(out, carrierHost), "carrier peer %s missing from the WAN bypass: %v", carrierHost, out.Plan.Bypass)
				raw, err := ConnectionValidationConfig(cfg)
				require.NoError(t, err)
				require.NoError(t, engine.Validate(t.Context(), raw), "engine rejected the nested dependency graph")
			})
		}
	}
}

// A disabled carrier must fail the typed dial closed even when the carrier has
// its own fallback. The edge targets the shared block outbound, never the
// carrier's failover selector, and the carrier's explicit fallback stays
// available only for traffic routed to the carrier itself.
func TestDetourDisabledCarrierBlocksExactEdge(t *testing.T) {
	const carrierHost, sourceHost = "198.51.100.20", "203.0.113.10"
	for name, carrier := range map[string]model.Connection{
		"wireguard": detourWireGuard("carrier", carrierHost+":51820", ""),
		"amneziawg": detourAmneziaWG("carrier", carrierHost, ""),
	} {
		t.Run(name, func(t *testing.T) {
			carrier.Disabled = true
			carrier.Fallback = model.TargetDirect
			sources := []model.Connection{
				detourWireGuard("edge-wg", sourceHost+":443", "carrier"),
				detourAmneziaWG("edge-awg", sourceHost, "carrier"),
				detourVLESSLink("edge-link", sourceHost, "carrier"),
				detourVLESSRaw("edge-raw", sourceHost, "carrier"),
			}
			for i := range sources {
				sources[i].Fallback = model.TargetDirect
			}
			cfg, out, doc := compileDetour(t, append(sources, carrier)...)
			for _, id := range []string{"edge-wg", "edge-awg"} {
				assert.Equal(t, model.TargetBlock, endpointByTag(t, doc, id)["detour"], "%s detour", id)
			}
			for _, id := range []string{"edge-link", "edge-raw"} {
				assert.Equal(t, model.TargetBlock, outboundByTag(t, doc, id)["detour"], "%s detour", id)
			}
			assert.False(t, hasEndpoint(doc, "carrier"), "disabled carrier was emitted as an endpoint")
			assert.Equal(t, 1, blockOutbounds(t, doc), "want one shared outbound")
			// The carrier's own fallback keeps working for ordinary routing.
			assert.Equal(t, []any{"failover-carrier"}, outboundByTag(t, doc, "carrier")["outbounds"], "disabled carrier relay changed")
			assert.Equal(t, model.TargetDirect, outboundByTag(t, doc, "failover-carrier")["default"], "carrier fallback changed")
			for _, id := range []string{"edge-wg", "edge-awg", "edge-link", "edge-raw"} {
				chain := outboundByTag(t, doc, "failover-"+id)
				assert.Equal(t, id, chain["default"], "%s explicit fallback changed", id)
			}
			assert.False(t, hasBypass(out, carrierHost), "disabled pair contributed a WAN bypass: %v", out.Plan.Bypass)
			assert.False(t, hasBypass(out, sourceHost), "disabled pair contributed a WAN bypass: %v", out.Plan.Bypass)
			for _, id := range []string{"edge-wg", "edge-awg", "edge-link", "edge-raw"} {
				assert.Equal(t, sourceHost, out.ServerHosts[id], "%s host metadata lost", id)
			}
			assert.NotContains(t, out.ServerHosts, "carrier", "disabled carrier kept host inventory")
			raw, err := ConnectionValidationConfig(cfg)
			require.NoError(t, err)
			require.NoError(t, engine.Validate(t.Context(), raw), "engine rejected blocked endpoint edges")
		})
	}
}

func TestConnectionDetourCompilation(t *testing.T) {
	const carrierHost, linkHost, rawHost, legacyHost = "203.0.113.80", "198.51.100.80", "198.51.100.81", "192.0.2.80"
	for _, tc := range []struct {
		name     string
		disabled bool
		extra    bool // another selector already requires block
	}{
		{name: "active carrier"},
		{name: "disabled carrier", disabled: true},
		{name: "shared block", disabled: true, extra: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			link := detourVLESSLink("edge-link", linkHost, "carrier")
			link.Fallback = model.TargetDirect
			cfg := &model.Config{Connections: []model.Connection{
				link,
				detourVLESSRaw("edge-raw", rawHost, "carrier"),
				{ID: "carrier", Type: model.ConnAmneziaWG, Disabled: tc.disabled, Fallback: model.TargetDirect,
					AmneziaWG: strings.Replace(compileAWGProfile, "[2001:db8::1]", carrierHost, 1)},
				{ID: "raw-relay", Type: model.ConnSingBox, Outbound: obj{
					"type": "vless", "server": legacyHost, "server_port": 443, "uuid": detourVLESSUUID, "detour": "carrier",
				}},
			}}
			if tc.extra {
				cfg.Subscriptions = []model.Subscription{{ID: "offline-feed", Mode: model.SubscriptionAuto, URL: "https://example.com/feed", Disabled: true}}
				cfg.Connections = append(cfg.Connections, model.Connection{ID: "offline", Type: model.ConnLink, Link: "socks5://192.0.2.1:1080", Subscription: "offline-feed"})
			}
			cfg.Defaults()
			require.NoError(t, cfg.Validate())
			out, err := Compile(Input{Config: cfg})
			require.NoError(t, err)
			validation, err := ConnectionValidationConfig(cfg)
			require.NoError(t, err)
			wantTag, wantBlock, wantEndpoints := "carrier", 0, 1
			if tc.disabled {
				wantTag, wantBlock, wantEndpoints = model.TargetBlock, 1, 0
			}
			check := func(raw []byte) obj {
				t.Helper()
				var doc obj
				require.NoError(t, json.Unmarshal(raw, &doc))
				for _, id := range []string{"edge-link", "edge-raw"} {
					child := outboundByTag(t, doc, id)
					assert.Equal(t, wantTag, child["detour"], "%s: detour changed", id)
					assert.Equal(t, "edge.example", child["tls"].(obj)["server_name"], "%s: TLS server_name changed", id)
				}
				assert.Equal(t, "carrier", outboundByTag(t, doc, "raw-relay")["detour"], "legacy raw relay changed")
				if tc.extra {
					assert.Equal(t, model.TargetBlock, outboundByTag(t, doc, "subscription-offline-feed")["default"], "disabled subscription selector changed")
					assert.Equal(t, []any{"failover-offline"}, outboundByTag(t, doc, "offline")["outbounds"], "disabled subscription member relay changed")
				}
				assert.Equal(t, wantBlock, blockOutbounds(t, doc), "block outbounds")
				endpoints, _ := doc["endpoints"].([]any)
				require.Len(t, endpoints, wantEndpoints, "unexpected endpoints: %v", endpoints)
				if wantEndpoints != 0 {
					assert.Equal(t, "carrier", endpoints[0].(obj)["tag"])
					assert.Equal(t, "wireguard", endpoints[0].(obj)["type"])
				}
				if tc.disabled {
					assert.Equal(t, []any{"failover-carrier"}, outboundByTag(t, doc, "carrier")["outbounds"], "legacy disabled relay changed")
					assert.Equal(t, model.TargetDirect, outboundByTag(t, doc, "failover-carrier")["default"], "AWG fallback changed")
				}
				return doc
			}
			doc := check(out.SingBox)
			check(validation)
			if tc.disabled {
				// No native AWG constructor is needed for this dependency check.
				require.NoError(t, engine.Validate(t.Context(), validation), "engine rejected connection validation config")
			}
			for id, host := range map[string]string{"edge-link": linkHost, "edge-raw": rawHost, "raw-relay": legacyHost, "carrier": carrierHost} {
				wantBypass := id == "raw-relay" || id == "carrier" && !tc.disabled
				wantHost := host
				if id == "carrier" && tc.disabled {
					wantHost = ""
				}
				assert.Equal(t, wantBypass, hasBypass(out, host), "%s: unexpected bypass: %v", id, out.Plan.Bypass)
				assert.Equal(t, wantHost, out.ServerHosts[id], "%s: unexpected server inventory: %v", id, out.ServerHosts)
			}
			assert.Equal(t, []any{"edge-link", model.TargetDirect}, outboundByTag(t, doc, "failover-edge-link")["outbounds"], "VLESS fallback changed")
			assert.NotContains(t, cfg.Connections[1].Outbound, "detour", "compiler modified the source raw profile")
		})
	}
}

// Fan-in is allowed: several sources share one carrier endpoint and one WAN
// bypass, and a shared block outbound is not duplicated.
func TestDetourFanInSharesCarrier(t *testing.T) {
	const carrierHost = "198.51.100.20"
	_, out, doc := compileDetour(t,
		detourWireGuard("edge-wg", "203.0.113.10:443", "carrier"),
		detourAmneziaWG("edge-awg", "203.0.113.11", "carrier"),
		detourVLESSLink("edge-link", "203.0.113.12", "carrier"),
		detourVLESSRaw("edge-raw", "203.0.113.13", "carrier"),
		detourAmneziaWG("carrier", carrierHost, ""),
	)
	assert.Nil(t, endpointByTag(t, doc, "carrier")["detour"], "shared carrier gained a detour")
	for tag, want := range map[string]string{
		"edge-wg": "carrier", "edge-awg": "carrier", "edge-link": "carrier", "edge-raw": "carrier",
	} {
		var got any
		if hasEndpoint(doc, tag) {
			got = endpointByTag(t, doc, tag)["detour"]
		} else {
			got = outboundByTag(t, doc, tag)["detour"]
		}
		assert.Equal(t, want, got, "%s detour", tag)
		assert.False(t, hasBypass(out, out.ServerHosts[tag]), "%s peer reached the WAN bypass: %v", tag, out.Plan.Bypass)
	}
	assert.Equal(t, 1, bypassCount(out, carrierHost), "carrier bypass entries")
	assert.Zero(t, blockOutbounds(t, doc), "active fan-in emitted block outbounds")
}

// Declaration order must not matter: the disabled set is collected before any
// edge is rendered, and references use tags rather than array positions.
func TestDetourDeclarationOrderIndependent(t *testing.T) {
	carrier := detourWireGuard("carrier", "198.51.100.20:51820", "")
	source := detourAmneziaWG("edge", "203.0.113.10", "carrier")
	_, out, doc := compileDetour(t, carrier, source)
	assert.Equal(t, "carrier", endpointByTag(t, doc, "edge")["detour"])
	assert.True(t, hasBypass(out, "198.51.100.20"), "unexpected bypass: %v", out.Plan.Bypass)
	assert.False(t, hasBypass(out, "203.0.113.10"), "unexpected bypass: %v", out.Plan.Bypass)

	carrier.Disabled = true
	carrier.Fallback = model.TargetDirect
	_, _, doc = compileDetour(t, carrier, source)
	assert.Equal(t, model.TargetBlock, endpointByTag(t, doc, "edge")["detour"], "want block when the carrier is declared first")
	assert.Equal(t, 1, blockOutbounds(t, doc))
}

// WARP profiles often expose the same public peer address on every tunnel. The
// inner peer is still dialed inside the carrier, so it must not add its own
// /32 exemption; a single entry already required by the standalone carrier is
// the safe collision outcome. An unrelated standalone profile using the same
// address still keeps its independent exemption.
func TestDetourInnerPeerNeverAddsWANBypass(t *testing.T) {
	const publicHost, innerOnly = "198.51.100.20", "203.0.113.10"
	carrier := detourWireGuard("carrier", publicHost+":51820", "")
	source := detourAmneziaWG("edge", publicHost, "carrier")
	_, out, _ := compileDetour(t, source, carrier)
	assert.Equal(t, 1, bypassCount(out, publicHost), "colliding peer bypass entries should match the carrier's single entry")
	assert.Equal(t, publicHost, out.ServerHosts["edge"], "inner host metadata lost")

	_, only, _ := compileDetour(t,
		detourAmneziaWG("edge", innerOnly, "carrier"),
		detourWireGuard("carrier", publicHost+":51820", ""),
	)
	assert.False(t, hasBypass(only, innerOnly), "inner-only peer reached the WAN bypass: %v", only.Plan.Bypass)

	// Adding the nested source must not change the exemptions requested by the
	// carrier and an unrelated standalone profile at the same literal.
	_, base, _ := compileDetour(t, carrier, detourVLESSLink("independent", publicHost, ""))
	_, shared, _ := compileDetour(t, source, carrier, detourVLESSLink("independent", publicHost, ""))
	assert.Equal(t, bypassCount(base, publicHost), bypassCount(shared, publicHost), "nested source changed independent bypass count")
}

// The typed edge always names the exact carrier, while groups and clients that
// route to that carrier keep using its failover selector. Health switching is
// therefore separate from the nested dial path.
func TestDetourCarrierFallbackStaysSeparate(t *testing.T) {
	carrier := detourWireGuard("carrier", "198.51.100.20:51820", "")
	carrier.Fallback = model.TargetDirect
	source := detourAmneziaWG("edge", "203.0.113.10", "carrier")
	cfg := &model.Config{
		Connections: []model.Connection{source, carrier},
		Groups:      []model.Group{{Name: "via-carrier", Target: "carrier", Entries: []string{"example.com"}}},
	}
	cfg.Defaults()
	require.NoError(t, cfg.Validate())
	out, err := Compile(Input{Config: cfg, RuleSetDir: t.TempDir()})
	require.NoError(t, err)
	var doc obj
	require.NoError(t, json.Unmarshal(out.SingBox, &doc))
	assert.Equal(t, "carrier", endpointByTag(t, doc, "edge")["detour"], "typed edge followed a selector")
	assert.Nil(t, endpointByTag(t, doc, "carrier")["detour"], "carrier gained its own detour")
	chain := outboundByTag(t, doc, "failover-carrier")
	assert.Equal(t, "carrier", chain["default"], "carrier fallback changed")
	assert.Equal(t, []any{"carrier", model.TargetDirect}, chain["outbounds"], "carrier fallback changed")
	routed := false
	for _, value := range doc["route"].(obj)["rules"].([]any) {
		if rule := value.(obj); rule["outbound"] == "failover-carrier" {
			routed = true
		}
	}
	assert.True(t, routed, "group routing no longer targets the carrier's failover selector")
}

// Raw endpoints keep their own embedded detour field and the legacy WAN
// bypass: only an explicit top-level Connection.Detour opts into a typed edge.
func TestDetourLeavesRawEndpointReference(t *testing.T) {
	const rawHost = "203.0.113.30"
	raw := model.Connection{ID: "raw", Type: model.ConnSingBox, Endpoint: obj{
		"type": "wireguard", "system": false,
		"address":     []string{"10.9.0.2/32"},
		"private_key": detourWGKey,
		"peers": []any{obj{
			"address": "203.0.113.30", "port": 51820,
			"public_key": detourWGKey, "allowed_ips": []string{"0.0.0.0/0"},
		}},
		"detour": "legacy-carrier",
	}}
	_, out, doc := compileDetour(t, raw, detourWireGuard("legacy-carrier", "198.51.100.20:51820", ""))
	assert.Equal(t, "legacy-carrier", endpointByTag(t, doc, "raw")["detour"], "raw endpoint detour changed")
	assert.True(t, hasBypass(out, rawHost), "legacy raw endpoint lost its WAN bypass: %v", out.Plan.Bypass)
	assert.Equal(t, rawHost, out.ServerHosts["raw"], "raw endpoint host metadata lost")
}

func TestRouterCarrierBindsSourceTransportOrBlocksIt(t *testing.T) {
	const iface, peer = "wg-router", "203.0.113.10"
	for _, tc := range []struct {
		name     string
		disabled bool
	}{{"enabled", false}, {"disabled", true}} {
		t.Run(tc.name, func(t *testing.T) {
			carrier := model.Connection{
				ID: "carrier", Type: model.ConnSingBox, Disabled: tc.disabled, Fallback: model.TargetDirect,
				Outbound: obj{"type": "direct", "bind_interface": iface},
			}
			trojan := model.Connection{
				ID: "edge-trojan", Type: model.ConnSingBox, Detour: carrier.ID, Fallback: model.TargetDirect,
				Outbound: obj{"type": "trojan", "server": peer, "server_port": 443, "password": "test-password",
					"connect_timeout": "3s", "tls": obj{"enabled": true, "server_name": "edge.example"}},
			}
			socks := model.Connection{
				ID: "edge-socks", Type: model.ConnSingBox, Detour: carrier.ID,
				Outbound: obj{"type": "socks", "server": peer, "server_port": 1080, "udp_over_tcp": true},
			}
			awg := detourAmneziaWG("edge-awg", peer, carrier.ID)
			awg.AmneziaWG = strings.Replace(awg.AmneziaWG, "[Peer]", "ListenPort = 51820\n[Peer]", 1)
			relay := detourVLESSRaw("raw-relay", "203.0.113.11", "")
			relay.Outbound["detour"] = "edge-wg"
			cfg, out, doc := compileDetour(t,
				detourWireGuard("edge-wg", peer+":51820", carrier.ID),
				awg,
				detourVLESSLink("edge-link", peer, carrier.ID),
				socks, trojan, relay, carrier,
			)
			for i, typ := range []string{"wireguard", "wireguard", "vless", "socks", "trojan"} {
				cn := cfg.Connections[i]
				assert.Equal(t, peer, out.ServerHosts[cn.ID], "%s: lost server metadata", cn.ID)
				if tc.disabled {
					o := outboundByTag(t, doc, cn.ID)
					assert.Equal(t, "block", o["type"], "%s: disabled carrier started source transport: %v", cn.ID, o)
					assert.Len(t, o, 2, "%s: disabled carrier started source transport: %v", cn.ID, o)
					assert.False(t, hasEndpoint(doc, cn.ID), "%s: disabled carrier started source transport", cn.ID)
					continue
				}
				var transport obj
				if typ == "wireguard" {
					transport = endpointByTag(t, doc, cn.ID)
				} else {
					transport = outboundByTag(t, doc, cn.ID)
				}
				assert.Equal(t, typ, transport["type"], "%s: source is not bound to the exact router interface: %v", cn.ID, transport)
				assert.Equal(t, iface, transport["bind_interface"], "%s: source is not bound to the exact router interface: %v", cn.ID, transport)
				assert.Nil(t, transport["detour"], "%s: source is not bound to the exact router interface: %v", cn.ID, transport)
			}
			assert.False(t, hasBypass(out, peer), "nested peer got a WAN interception exemption: %v", out.Plan.Bypass)
			gotCarrier := outboundByTag(t, doc, carrier.ID)
			if tc.disabled {
				assert.Equal(t, "selector", gotCarrier["type"], "disabled carrier lost its independent fallback relay")
				assert.Equal(t, []any{"failover-carrier"}, gotCarrier["outbounds"], "disabled carrier lost its independent fallback relay")
			} else {
				assert.Equal(t, "direct", gotCarrier["type"], "standalone carrier transport changed")
				assert.Equal(t, iface, gotCarrier["bind_interface"], "standalone carrier transport changed")
				raw := outboundByTag(t, doc, trojan.ID)
				assert.Equal(t, "3s", raw["connect_timeout"], "raw transport options changed")
				assert.Equal(t, "edge.example", raw["tls"].(obj)["server_name"], "raw transport SNI changed")
				assert.Equal(t, float64(51820), endpointByTag(t, doc, awg.ID)["listen_port"], "AmneziaWG listener lost its bound port")
				assert.Equal(t, true, outboundByTag(t, doc, socks.ID)["udp_over_tcp"], "SOCKS transport lost UDP-over-TCP")
			}
			o := outboundByTag(t, doc, relay.ID)
			assert.Equal(t, "edge-wg", o["detour"], "legacy raw reference changed")
			assert.Nil(t, o["bind_interface"], "legacy raw reference changed")
			assert.Equal(t, []any{trojan.ID, model.TargetDirect}, outboundByTag(t, doc, "failover-"+trojan.ID)["outbounds"], "source's explicit fallback changed")
			assert.Nil(t, trojan.Outbound["bind_interface"], "compile mutated the source profile")
			assert.Nil(t, trojan.Outbound["detour"], "compile mutated the source profile")
			raw, err := ConnectionValidationConfig(cfg)
			require.NoError(t, err)
			require.NoError(t, engine.Validate(t.Context(), raw), "engine rejected router carrier graph")
		})
	}
}

func TestDisabledRouterCarrierDoesNotHideInvalidTransport(t *testing.T) {
	child := model.Connection{
		ID: "child", Type: model.ConnSingBox, Detour: "carrier",
		Outbound: obj{"type": "anytls", "server": "203.0.113.10", "server_port": 443, "password": "test-password"},
	}
	carrier := model.Connection{
		ID: "carrier", Type: model.ConnSingBox, Disabled: true,
		Outbound: obj{"type": "direct", "bind_interface": "wg-router"},
	}
	cfg, _, doc := compileDetour(t, child, carrier)
	assert.Equal(t, "block", outboundByTag(t, doc, child.ID)["type"], "disabled carrier activated its dependent")
	raw, err := ConnectionValidationConfig(cfg)
	require.NoError(t, err)
	err = engine.Validate(t.Context(), raw)
	require.Error(t, err, "expected validation to reject AnyTLS without TLS")
	assert.Contains(t, strings.ToLower(err.Error()), "tls", "expected validation to reject AnyTLS without TLS")
}
