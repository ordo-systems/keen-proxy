package compile

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func subscriptionYAML(mode string) string {
	selected := ""
	if mode == "manual" {
		selected = "\n    selected: feed-bbb"
	}
	return `
lan: {interface: br0, wan: eth3}
dns: {upstreams: ["https://1.1.1.1/dns-query"]}
connections:
  - id: feed-aaa
    name: A
    type: link
    link: "vless://11111111-2222-3333-4444-555555555555@a.example:443?security=tls#A"
    subscription: feed
  - id: feed-bbb
    name: B
    type: link
    link: "trojan://pw@b.example:443#B"
    subscription: feed
subscriptions:
  - id: feed
    name: Feed
    url: "https://provider.example/sub"
    mode: ` + mode + selected + `
    auto_update: true
groups:
  - {name: Foreign, target: feed, entries: ["youtube.com"]}
networks:
  - {name: Home, cidr: 192.168.7.0/24, mode: split, target: feed}
`
}

func compileSubscription(t *testing.T, mode string) (Output, map[string]any) {
	t.Helper()
	cfg, err := model.Parse([]byte(subscriptionYAML(mode)))
	require.NoError(t, err)
	out, err := Compile(Input{Config: cfg, RuleSetDir: "/var/keenproxy"})
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, json.Unmarshal(out.SingBox, &doc))
	return out, doc
}

func outboundByTag(t *testing.T, doc map[string]any, tag string) map[string]any {
	t.Helper()
	for _, o := range doc["outbounds"].([]any) {
		ob := o.(map[string]any)
		if ob["tag"] == tag {
			return ob
		}
	}
	require.Failf(t, "outbound not found", "outbound %q not found", tag)
	return nil
}

func TestPresetSubscriptionMember(t *testing.T) {
	for _, tc := range []struct {
		name, member, want string
		change             func(*model.Config)
	}{
		{"manual picks B but preset pins A", "feed-aaa", "feed-aaa", nil},
		{"removed", "gone", "block", nil},
		{"disabled", "feed-aaa", "block", func(c *model.Config) { c.Connections[0].Disabled = true }},
		{"feed off", "feed-aaa", "block", func(c *model.Config) { c.Subscriptions[0].Disabled = true }},
		{"wrong owner", "feed-aaa", "block", func(c *model.Config) { c.Connections[0].Subscription = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := strings.Replace(subscriptionYAML("manual"), "target: feed, entries", "target: feed, preset: {id: youtube, version: v1}, subscription_member: "+tc.member+", entries", 1)
			cfg, err := model.Parse([]byte(raw))
			require.NoError(t, err)
			if tc.change != nil {
				tc.change(cfg)
			}
			out, err := Compile(Input{Config: cfg, RuleSetDir: "/var/keenproxy"})
			require.NoError(t, err)
			var doc map[string]any
			require.NoError(t, json.Unmarshal(out.SingBox, &doc))
			outboundByTag(t, doc, tc.want)
			clientHits, networkHits := 0, 0
			full := false
			for _, rule := range doc["route"].(map[string]any)["rules"].([]any) {
				r := rule.(map[string]any)
				if r["outbound"] == "subscription-feed" {
					full = true
				}
				rawRule, _ := json.Marshal(r)
				if !strings.Contains(string(rawRule), `"group-0"`) && !strings.Contains(string(rawRule), `"dns-`) {
					continue
				}
				require.Equal(t, tc.want, r["outbound"], "want route via %s: %v", tc.want, r)
				source := r
				if r["type"] == "logical" {
					require.Equal(t, "and", r["mode"], "source must be required: %v", r)
					source = r["rules"].([]any)[0].(map[string]any)
				}
				switch {
				case reflect.DeepEqual(source["rule_set"], []any{"clients-split"}):
					clientHits++
				case reflect.DeepEqual(source["source_ip_cidr"], []any{"192.168.7.0/24"}):
					networkHits++
				default:
					require.Failf(t, "missing split source", "missing split source: %v", r)
				}
			}
			require.Equal(t, 2, clientHits, "expected client and network split routes (including DNS fallback) via %s and a separate full selector: %v", tc.want, doc["route"])
			require.Equal(t, 2, networkHits, "expected client and network split routes (including DNS fallback) via %s and a separate full selector: %v", tc.want, doc["route"])
			require.True(t, full, "expected client and network split routes (including DNS fallback) via %s and a separate full selector: %v", tc.want, doc["route"])
		})
	}
}

func TestSubscriptionSelectorAuto(t *testing.T) {
	out, doc := compileSubscription(t, "auto")
	sel := outboundByTag(t, doc, "subscription-feed")
	require.Equal(t, "selector", sel["type"], "type")
	assert.Equal(t, false, sel["interrupt_exist_connections"], "subscription switches must keep existing connections")
	members := sel["outbounds"].([]any)
	assert.Equal(t, []any{"feed-aaa", "feed-bbb"}, members, "members")
	assert.Equal(t, "feed-aaa", sel["default"], "auto default")
	require.Len(t, out.Subscriptions, 1, "output chains: %+v", out.Subscriptions)
	require.Equal(t, "feed", out.Subscriptions[0].ID, "output chains: %+v", out.Subscriptions)
	assert.Contains(t, string(out.SingBox), `"outbound": "subscription-feed"`, "group does not route through the subscription selector")
}

func TestSubscriptionSelectorManual(t *testing.T) {
	out, doc := compileSubscription(t, "manual")
	sel := outboundByTag(t, doc, "subscription-feed")
	// The compiled default stays selection-independent so manual switches
	// never restart the engine; the daemon applies Selected at runtime.
	assert.Equal(t, "feed-aaa", sel["default"], "compiled default")
	require.Len(t, out.Subscriptions, 1, "chain selection: %+v", out.Subscriptions)
	require.Equal(t, "feed-bbb", out.Subscriptions[0].Selected, "chain selection: %+v", out.Subscriptions)
	require.Equal(t, "manual", out.Subscriptions[0].Mode, "chain selection: %+v", out.Subscriptions)
	assert.Equal(t, "feed-bbb", out.Subscriptions[0].DefaultMember(), "runtime default must honor the manual selection")
}

func TestSubscriptionDisabledBlocks(t *testing.T) {
	cfg, err := model.Parse([]byte(subscriptionYAML("auto")))
	require.NoError(t, err)
	cfg.Subscriptions[0].Disabled = true
	out, err := Compile(Input{Config: cfg, RuleSetDir: "/var/keenproxy"})
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, json.Unmarshal(out.SingBox, &doc))
	sel := outboundByTag(t, doc, "subscription-feed")
	members := sel["outbounds"].([]any)
	assert.Equal(t, []any{model.TargetBlock}, members, "disabled subscription must block")
	outboundByTag(t, doc, model.TargetBlock)
}

func TestSubscriptionEmptyBlocks(t *testing.T) {
	cfg, err := model.Parse([]byte(subscriptionYAML("auto")))
	require.NoError(t, err)
	cfg.Connections = nil
	out, err := Compile(Input{Config: cfg, RuleSetDir: "/var/keenproxy"})
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, json.Unmarshal(out.SingBox, &doc))
	sel := outboundByTag(t, doc, "subscription-feed")
	members := sel["outbounds"].([]any)
	assert.Equal(t, []any{model.TargetBlock}, members, "empty subscription must block")
}

func TestSubscriptionFullClientClass(t *testing.T) {
	cfg, err := model.Parse([]byte(subscriptionYAML("auto")))
	require.NoError(t, err)
	cfg.Clients = []model.Client{{Name: "Phone", MAC: "02:00:00:00:00:10", IP: "192.168.7.104", Mode: model.ModeFull, Target: "feed"}}
	out, err := Compile(Input{Config: cfg, RuleSetDir: "/var/keenproxy"})
	require.NoError(t, err)
	require.Contains(t, out.RuleSets, FullClientRuleSetFilename("feed"), "missing clients-full-feed class")
	assert.Contains(t, string(out.SingBox), `"clients-full-feed"`, "class not referenced in routing")
}

func TestSubscriptionServerHosts(t *testing.T) {
	out, _ := compileSubscription(t, "auto")
	assert.Equal(t, "a.example", out.ServerHosts["feed-aaa"], "server hosts: %v", out.ServerHosts)
	assert.Equal(t, "b.example", out.ServerHosts["feed-bbb"], "server hosts: %v", out.ServerHosts)
}
