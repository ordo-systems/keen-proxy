package compile

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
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
	if err != nil {
		t.Fatal(err)
	}
	out, err := Compile(Input{Config: cfg, RuleSetDir: "/var/keenproxy"})
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(out.SingBox, &doc); err != nil {
		t.Fatal(err)
	}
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
	t.Fatalf("outbound %q not found", tag)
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
			if err != nil {
				t.Fatal(err)
			}
			if tc.change != nil {
				tc.change(cfg)
			}
			out, err := Compile(Input{Config: cfg, RuleSetDir: "/var/keenproxy"})
			if err != nil {
				t.Fatal(err)
			}
			var doc map[string]any
			if err := json.Unmarshal(out.SingBox, &doc); err != nil {
				t.Fatal(err)
			}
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
				if r["outbound"] != tc.want {
					t.Fatalf("want route via %s: %v", tc.want, r)
				}
				source := r
				if r["type"] == "logical" {
					if r["mode"] != "and" {
						t.Fatalf("source must be required: %v", r)
					}
					source = r["rules"].([]any)[0].(map[string]any)
				}
				switch {
				case reflect.DeepEqual(source["rule_set"], []any{"clients-split"}):
					clientHits++
				case reflect.DeepEqual(source["source_ip_cidr"], []any{"192.168.7.0/24"}):
					networkHits++
				default:
					t.Fatalf("missing split source: %v", r)
				}
			}
			if clientHits != 2 || networkHits != 2 || !full {
				t.Fatalf("expected client and network split routes (including DNS fallback) via %s and a separate full selector: %v", tc.want, doc["route"])
			}
		})
	}
}

func TestSubscriptionSelectorAuto(t *testing.T) {
	out, doc := compileSubscription(t, "auto")
	sel := outboundByTag(t, doc, "subscription-feed")
	if sel["type"] != "selector" {
		t.Fatalf("type: %v", sel["type"])
	}
	if sel["interrupt_exist_connections"] != false {
		t.Error("subscription switches must keep existing connections")
	}
	members := sel["outbounds"].([]any)
	if len(members) != 2 || members[0] != "feed-aaa" || members[1] != "feed-bbb" {
		t.Errorf("members: %v", members)
	}
	if sel["default"] != "feed-aaa" {
		t.Errorf("auto default: %v", sel["default"])
	}
	if len(out.Subscriptions) != 1 || out.Subscriptions[0].ID != "feed" {
		t.Fatalf("output chains: %+v", out.Subscriptions)
	}
	if !strings.Contains(string(out.SingBox), `"outbound": "subscription-feed"`) {
		t.Error("group does not route through the subscription selector")
	}
}

func TestSubscriptionSelectorManual(t *testing.T) {
	out, doc := compileSubscription(t, "manual")
	sel := outboundByTag(t, doc, "subscription-feed")
	// The compiled default stays selection-independent so manual switches
	// never restart the engine; the daemon applies Selected at runtime.
	if sel["default"] != "feed-aaa" {
		t.Errorf("compiled default: %v", sel["default"])
	}
	if len(out.Subscriptions) != 1 || out.Subscriptions[0].Selected != "feed-bbb" || out.Subscriptions[0].Mode != "manual" {
		t.Fatalf("chain selection: %+v", out.Subscriptions)
	}
	if out.Subscriptions[0].DefaultMember() != "feed-bbb" {
		t.Error("runtime default must honor the manual selection")
	}
}

func TestSubscriptionDisabledBlocks(t *testing.T) {
	cfg, err := model.Parse([]byte(subscriptionYAML("auto")))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Subscriptions[0].Disabled = true
	out, err := Compile(Input{Config: cfg, RuleSetDir: "/var/keenproxy"})
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	json.Unmarshal(out.SingBox, &doc)
	sel := outboundByTag(t, doc, "subscription-feed")
	members := sel["outbounds"].([]any)
	if len(members) != 1 || members[0] != model.TargetBlock {
		t.Errorf("disabled subscription must block, got %v", members)
	}
	outboundByTag(t, doc, model.TargetBlock)
}

func TestSubscriptionEmptyBlocks(t *testing.T) {
	cfg, err := model.Parse([]byte(subscriptionYAML("auto")))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Connections = nil
	out, err := Compile(Input{Config: cfg, RuleSetDir: "/var/keenproxy"})
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	json.Unmarshal(out.SingBox, &doc)
	sel := outboundByTag(t, doc, "subscription-feed")
	members := sel["outbounds"].([]any)
	if len(members) != 1 || members[0] != model.TargetBlock {
		t.Errorf("empty subscription must block, got %v", members)
	}
}

func TestSubscriptionFullClientClass(t *testing.T) {
	cfg, err := model.Parse([]byte(subscriptionYAML("auto")))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Clients = []model.Client{{Name: "Phone", MAC: "02:00:00:00:00:10", IP: "192.168.7.104", Mode: model.ModeFull, Target: "feed"}}
	out, err := Compile(Input{Config: cfg, RuleSetDir: "/var/keenproxy"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := out.RuleSets[FullClientRuleSetFilename("feed")]; !ok {
		t.Fatal("missing clients-full-feed class")
	}
	if !strings.Contains(string(out.SingBox), `"clients-full-feed"`) {
		t.Error("class not referenced in routing")
	}
}

func TestSubscriptionServerHosts(t *testing.T) {
	out, _ := compileSubscription(t, "auto")
	if out.ServerHosts["feed-aaa"] != "a.example" || out.ServerHosts["feed-bbb"] != "b.example" {
		t.Errorf("server hosts: %v", out.ServerHosts)
	}
}
