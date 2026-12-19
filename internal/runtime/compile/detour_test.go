package compile

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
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
	if err := cfg.Validate(); err != nil {
		t.Fatalf("model rejected the typed pair: %v", err)
	}
	out, err := Compile(Input{Config: cfg, RuleSetDir: t.TempDir()})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	var doc obj
	if err := json.Unmarshal(out.SingBox, &doc); err != nil {
		t.Fatal(err)
	}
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
	t.Fatalf("endpoint %q not found: %v", tag, doc["endpoints"])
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
			if ob["type"] != "block" {
				t.Fatalf("tag %q is not a block outbound: %v", model.TargetBlock, ob)
			}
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
				if ep := endpointByTag(t, doc, "carrier"); ep["detour"] != nil {
					t.Fatalf("standalone carrier gained a detour: %v", ep)
				}
				switch source.Type {
				case model.ConnWireGuard, model.ConnAmneziaWG:
					if ep := endpointByTag(t, doc, "edge"); ep["detour"] != "carrier" {
						t.Fatalf("native endpoint detour = %v, want carrier", ep["detour"])
					}
				default:
					if o := outboundByTag(t, doc, "edge"); o["detour"] != "carrier" {
						t.Fatalf("outbound detour = %v, want carrier", o["detour"])
					}
				}
				if out.ServerHosts["edge"] != sourceHost || out.ServerHosts["carrier"] != carrierHost {
					t.Fatalf("server inventory lost a host: %v", out.ServerHosts)
				}
				if hasBypass(out, sourceHost) {
					t.Fatalf("nested peer %s reached the WAN bypass: %v", sourceHost, out.Plan.Bypass)
				}
				if !hasBypass(out, carrierHost) {
					t.Fatalf("carrier peer %s missing from the WAN bypass: %v", carrierHost, out.Plan.Bypass)
				}
				raw, err := ConnectionValidationConfig(cfg)
				if err != nil {
					t.Fatal(err)
				}
				if err := engine.Validate(t.Context(), raw); err != nil {
					t.Fatalf("engine rejected the nested dependency graph: %v", err)
				}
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
				if ep := endpointByTag(t, doc, id); ep["detour"] != model.TargetBlock {
					t.Fatalf("%s detour = %v, want block", id, ep["detour"])
				}
			}
			for _, id := range []string{"edge-link", "edge-raw"} {
				if o := outboundByTag(t, doc, id); o["detour"] != model.TargetBlock {
					t.Fatalf("%s detour = %v, want block", id, o["detour"])
				}
			}
			if hasEndpoint(doc, "carrier") {
				t.Fatal("disabled carrier was emitted as an endpoint")
			}
			if count := blockOutbounds(t, doc); count != 1 {
				t.Fatalf("block outbounds = %d, want one shared outbound", count)
			}
			// The carrier's own fallback keeps working for ordinary routing.
			if relay := outboundByTag(t, doc, "carrier"); !slices.Equal(relay["outbounds"].([]any), []any{"failover-carrier"}) {
				t.Fatalf("disabled carrier relay changed: %v", relay)
			}
			if chain := outboundByTag(t, doc, "failover-carrier"); chain["default"] != model.TargetDirect {
				t.Fatalf("carrier fallback changed: %v", chain)
			}
			for _, id := range []string{"edge-wg", "edge-awg", "edge-link", "edge-raw"} {
				chain := outboundByTag(t, doc, "failover-"+id)
				if chain["default"] != id {
					t.Fatalf("%s explicit fallback changed: %v", id, chain)
				}
			}
			if hasBypass(out, carrierHost) || hasBypass(out, sourceHost) {
				t.Fatalf("disabled pair contributed a WAN bypass: %v", out.Plan.Bypass)
			}
			for _, id := range []string{"edge-wg", "edge-awg", "edge-link", "edge-raw"} {
				if out.ServerHosts[id] != sourceHost {
					t.Fatalf("%s host metadata lost: %v", id, out.ServerHosts)
				}
			}
			if _, exists := out.ServerHosts["carrier"]; exists {
				t.Fatalf("disabled carrier kept host inventory: %v", out.ServerHosts)
			}
			raw, err := ConnectionValidationConfig(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err := engine.Validate(t.Context(), raw); err != nil {
				t.Fatalf("engine rejected blocked endpoint edges: %v", err)
			}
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
			if err := cfg.Validate(); err != nil {
				t.Fatal(err)
			}
			out, err := Compile(Input{Config: cfg})
			if err != nil {
				t.Fatal(err)
			}
			validation, err := ConnectionValidationConfig(cfg)
			if err != nil {
				t.Fatal(err)
			}
			wantTag, wantBlock, wantEndpoints := "carrier", 0, 1
			if tc.disabled {
				wantTag, wantBlock, wantEndpoints = model.TargetBlock, 1, 0
			}
			check := func(raw []byte) obj {
				t.Helper()
				var doc obj
				if err := json.Unmarshal(raw, &doc); err != nil {
					t.Fatal(err)
				}
				for _, id := range []string{"edge-link", "edge-raw"} {
					child := outboundByTag(t, doc, id)
					if child["detour"] != wantTag || child["tls"].(obj)["server_name"] != "edge.example" {
						t.Fatalf("%s: detour or TLS server_name changed: %v", id, child)
					}
				}
				if relay := outboundByTag(t, doc, "raw-relay"); relay["detour"] != "carrier" {
					t.Fatalf("legacy raw relay changed: %v", relay)
				}
				if tc.extra {
					if sub := outboundByTag(t, doc, "subscription-offline-feed"); sub["default"] != model.TargetBlock {
						t.Fatalf("disabled subscription selector changed: %v", sub)
					}
					if relay := outboundByTag(t, doc, "offline"); !slices.Equal(relay["outbounds"].([]any), []any{"failover-offline"}) {
						t.Fatalf("disabled subscription member relay changed: %v", relay)
					}
				}
				if count := blockOutbounds(t, doc); count != wantBlock {
					t.Fatalf("block outbounds = %d, want %d", count, wantBlock)
				}
				endpoints, _ := doc["endpoints"].([]any)
				if len(endpoints) != wantEndpoints || len(endpoints) != 0 &&
					(endpoints[0].(obj)["tag"] != "carrier" || endpoints[0].(obj)["type"] != "wireguard") {
					t.Fatalf("unexpected endpoints: %v", endpoints)
				}
				if tc.disabled {
					if relay := outboundByTag(t, doc, "carrier"); !slices.Equal(relay["outbounds"].([]any), []any{"failover-carrier"}) {
						t.Fatalf("legacy disabled relay changed: %v", relay)
					}
					if carrier := outboundByTag(t, doc, "failover-carrier"); carrier["default"] != model.TargetDirect {
						t.Fatalf("AWG fallback changed: %v", carrier)
					}
				}
				return doc
			}
			doc := check(out.SingBox)
			check(validation)
			if tc.disabled {
				// No native AWG constructor is needed for this dependency check.
				if err := engine.Validate(t.Context(), validation); err != nil {
					t.Fatalf("engine rejected connection validation config: %v", err)
				}
			}
			for id, host := range map[string]string{"edge-link": linkHost, "edge-raw": rawHost, "raw-relay": legacyHost, "carrier": carrierHost} {
				wantBypass := id == "raw-relay" || id == "carrier" && !tc.disabled
				wantHost := host
				if id == "carrier" && tc.disabled {
					wantHost = ""
				}
				if hasBypass(out, host) != wantBypass || out.ServerHosts[id] != wantHost {
					t.Fatalf("%s: unexpected bypass or server inventory: %v, %v", id, out.Plan.Bypass, out.ServerHosts)
				}
			}
			if child := outboundByTag(t, doc, "failover-edge-link"); !slices.Equal(child["outbounds"].([]any), []any{"edge-link", model.TargetDirect}) {
				t.Fatalf("VLESS fallback changed: %v", child)
			}
			if _, mutated := cfg.Connections[1].Outbound["detour"]; mutated {
				t.Fatal("compiler modified the source raw profile")
			}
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
	if ep := endpointByTag(t, doc, "carrier"); ep["detour"] != nil {
		t.Fatalf("shared carrier gained a detour: %v", ep)
	}
	for tag, want := range map[string]string{
		"edge-wg": "carrier", "edge-awg": "carrier", "edge-link": "carrier", "edge-raw": "carrier",
	} {
		var got any
		if hasEndpoint(doc, tag) {
			got = endpointByTag(t, doc, tag)["detour"]
		} else {
			got = outboundByTag(t, doc, tag)["detour"]
		}
		if got != want {
			t.Fatalf("%s detour = %v, want %s", tag, got, want)
		}
		if hasBypass(out, out.ServerHosts[tag]) {
			t.Fatalf("%s peer reached the WAN bypass: %v", tag, out.Plan.Bypass)
		}
	}
	if count := bypassCount(out, carrierHost); count != 1 {
		t.Fatalf("carrier bypass entries = %d, want 1", count)
	}
	if count := blockOutbounds(t, doc); count != 0 {
		t.Fatalf("active fan-in emitted %d block outbounds", count)
	}
}

// Declaration order must not matter: the disabled set is collected before any
// edge is rendered, and references use tags rather than array positions.
func TestDetourDeclarationOrderIndependent(t *testing.T) {
	carrier := detourWireGuard("carrier", "198.51.100.20:51820", "")
	source := detourAmneziaWG("edge", "203.0.113.10", "carrier")
	_, out, doc := compileDetour(t, carrier, source)
	if ep := endpointByTag(t, doc, "edge"); ep["detour"] != "carrier" {
		t.Fatalf("edge detour = %v, want carrier", ep["detour"])
	}
	if !hasBypass(out, "198.51.100.20") || hasBypass(out, "203.0.113.10") {
		t.Fatalf("unexpected bypass: %v", out.Plan.Bypass)
	}

	carrier.Disabled = true
	carrier.Fallback = model.TargetDirect
	_, _, doc = compileDetour(t, carrier, source)
	if ep := endpointByTag(t, doc, "edge"); ep["detour"] != model.TargetBlock {
		t.Fatalf("edge detour = %v, want block when the carrier is declared first", ep["detour"])
	}
	if count := blockOutbounds(t, doc); count != 1 {
		t.Fatalf("block outbounds = %d, want 1", count)
	}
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
	if count := bypassCount(out, publicHost); count != 1 {
		t.Fatalf("colliding peer bypass entries = %d, want the carrier's single entry", count)
	}
	if out.ServerHosts["edge"] != publicHost {
		t.Fatalf("inner host metadata lost: %v", out.ServerHosts)
	}

	_, only, _ := compileDetour(t,
		detourAmneziaWG("edge", innerOnly, "carrier"),
		detourWireGuard("carrier", publicHost+":51820", ""),
	)
	if hasBypass(only, innerOnly) {
		t.Fatalf("inner-only peer reached the WAN bypass: %v", only.Plan.Bypass)
	}

	// Adding the nested source must not change the exemptions requested by the
	// carrier and an unrelated standalone profile at the same literal.
	_, base, _ := compileDetour(t, carrier, detourVLESSLink("independent", publicHost, ""))
	_, shared, _ := compileDetour(t, source, carrier, detourVLESSLink("independent", publicHost, ""))
	if count := bypassCount(shared, publicHost); count != bypassCount(base, publicHost) {
		t.Fatalf("nested source changed independent bypass count: %d vs %d", count, bypassCount(base, publicHost))
	}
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
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	out, err := Compile(Input{Config: cfg, RuleSetDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	var doc obj
	if err := json.Unmarshal(out.SingBox, &doc); err != nil {
		t.Fatal(err)
	}
	if ep := endpointByTag(t, doc, "edge"); ep["detour"] != "carrier" {
		t.Fatalf("typed edge followed a selector: %v", ep["detour"])
	}
	if ep := endpointByTag(t, doc, "carrier"); ep["detour"] != nil {
		t.Fatalf("carrier gained its own detour: %v", ep)
	}
	chain := outboundByTag(t, doc, "failover-carrier")
	if chain["default"] != "carrier" || !slices.Equal(chain["outbounds"].([]any), []any{"carrier", model.TargetDirect}) {
		t.Fatalf("carrier fallback changed: %v", chain)
	}
	routed := false
	for _, value := range doc["route"].(obj)["rules"].([]any) {
		if rule := value.(obj); rule["outbound"] == "failover-carrier" {
			routed = true
		}
	}
	if !routed {
		t.Fatal("group routing no longer targets the carrier's failover selector")
	}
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
	if ep := endpointByTag(t, doc, "raw"); ep["detour"] != "legacy-carrier" {
		t.Fatalf("raw endpoint detour changed: %v", ep)
	}
	if !hasBypass(out, rawHost) {
		t.Fatalf("legacy raw endpoint lost its WAN bypass: %v", out.Plan.Bypass)
	}
	if out.ServerHosts["raw"] != rawHost {
		t.Fatalf("raw endpoint host metadata lost: %v", out.ServerHosts)
	}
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
				if out.ServerHosts[cn.ID] != peer {
					t.Fatalf("%s: lost server metadata: %v", cn.ID, out.ServerHosts)
				}
				if tc.disabled {
					o := outboundByTag(t, doc, cn.ID)
					if o["type"] != "block" || len(o) != 2 || hasEndpoint(doc, cn.ID) {
						t.Fatalf("%s: disabled carrier started source transport: %v", cn.ID, o)
					}
					continue
				}
				var transport obj
				if typ == "wireguard" {
					transport = endpointByTag(t, doc, cn.ID)
				} else {
					transport = outboundByTag(t, doc, cn.ID)
				}
				if transport["type"] != typ || transport["bind_interface"] != iface || transport["detour"] != nil {
					t.Fatalf("%s: source is not bound to the exact router interface: %v", cn.ID, transport)
				}
			}
			if hasBypass(out, peer) {
				t.Fatalf("nested peer got a WAN interception exemption: %v", out.Plan.Bypass)
			}
			gotCarrier := outboundByTag(t, doc, carrier.ID)
			if tc.disabled {
				if gotCarrier["type"] != "selector" || !slices.Equal(gotCarrier["outbounds"].([]any), []any{"failover-carrier"}) {
					t.Fatalf("disabled carrier lost its independent fallback relay: %v", gotCarrier)
				}
			} else {
				if gotCarrier["type"] != "direct" || gotCarrier["bind_interface"] != iface {
					t.Fatalf("standalone carrier transport changed: %v", gotCarrier)
				}
				raw := outboundByTag(t, doc, trojan.ID)
				if raw["connect_timeout"] != "3s" || raw["tls"].(obj)["server_name"] != "edge.example" {
					t.Fatalf("raw transport options or SNI changed: %v", raw)
				}
				if got := endpointByTag(t, doc, awg.ID); got["listen_port"] != float64(51820) {
					t.Fatalf("AmneziaWG listener lost its bound port: %v", got)
				}
				if got := outboundByTag(t, doc, socks.ID); got["udp_over_tcp"] != true {
					t.Fatalf("SOCKS transport lost UDP-over-TCP: %v", got)
				}
			}
			if o := outboundByTag(t, doc, relay.ID); o["detour"] != "edge-wg" || o["bind_interface"] != nil {
				t.Fatalf("legacy raw reference changed: %v", o)
			}
			if chain := outboundByTag(t, doc, "failover-"+trojan.ID); !slices.Equal(chain["outbounds"].([]any), []any{trojan.ID, model.TargetDirect}) {
				t.Fatalf("source's explicit fallback changed: %v", chain)
			}
			if trojan.Outbound["bind_interface"] != nil || trojan.Outbound["detour"] != nil {
				t.Fatalf("compile mutated the source profile: %v", trojan.Outbound)
			}
			raw, err := ConnectionValidationConfig(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err := engine.Validate(t.Context(), raw); err != nil {
				t.Fatalf("engine rejected router carrier graph: %v", err)
			}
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
	if got := outboundByTag(t, doc, child.ID); got["type"] != "block" {
		t.Fatalf("disabled carrier activated its dependent: %v", got)
	}
	raw, err := ConnectionValidationConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Validate(t.Context(), raw); err == nil || !strings.Contains(strings.ToLower(err.Error()), "tls") {
		t.Fatalf("expected validation to reject AnyTLS without TLS, got %v", err)
	}
}
