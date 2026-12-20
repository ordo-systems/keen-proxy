package compile

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/option"
	sjson "github.com/sagernet/sing/common/json"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
)

// Groups and clients targeting a fallback-enabled connection route through its
// selector; the actual outbound retains the connection ID.
func TestFailoverSelector(t *testing.T) {
	cfg, err := model.Parse([]byte(`
lan: {interface: br0}
dns: {upstreams: ["https://1.1.1.1/dns-query"]}
connections:
  - {id: fi, type: link, link: "socks5://203.0.113.1:1080", fallback: nl}
  - {id: nl, type: link, link: "socks5://203.0.113.2:1080", fallback: de}
  - {id: de, type: link, link: "socks5://203.0.113.3:1080", fallback: direct}
  - {id: us, type: link, link: "socks5://203.0.113.4:1080"}
groups:
  - {name: Video, target: fi, entries: ["youtube.com"]}
  - {name: Chat, target: us, entries: ["chat.example"]}
networks:
  - {name: Home, cidr: 192.168.7.0/24, mode: split}
  - {name: Office, cidr: 10.0.0.0/24, mode: full, target: nl}
clients:
  - {name: TV, mac: "aa:bb:cc:dd:ee:01", ip: 192.168.7.20, mode: full, target: fi}
`))
	require.NoError(t, err)
	dir := t.TempDir()
	out, err := Compile(Input{Config: cfg, RuleSetDir: dir})
	require.NoError(t, err)
	require.Len(t, out.Failover, 3)
	require.Equal(t, "failover-fi", out.Failover[0].Tag)
	require.Equal(t, []string{"fi", "nl", "de", "direct"}, out.Failover[0].Chain)
	var parsed struct {
		Outbounds []map[string]any `json:"outbounds"`
		Route     struct {
			Rules []map[string]any `json:"rules"`
		} `json:"route"`
	}
	require.NoError(t, json.Unmarshal(out.SingBox, &parsed))
	var outs, rules []string
	for _, o := range parsed.Outbounds {
		b, _ := json.Marshal(o)
		outs = append(outs, string(b))
	}
	for _, r := range parsed.Route.Rules {
		b, _ := json.Marshal(r)
		rules = append(rules, string(b))
	}
	all := strings.Join(outs, "\n") + "\n" + strings.Join(rules, "\n")
	for _, want := range []string{
		`{"default":"fi","interrupt_exist_connections":true,"outbounds":["fi","nl","de","direct"],"tag":"failover-fi","type":"selector"}`,
		`"tag":"fi"`, // the connection remains a regular outbound
		`{"outbound":"failover-fi","rule_set":["group-0"],"source_ip_cidr":["192.168.7.0/24"]}`,
		`{"outbound":"us","rule_set":["group-1"],"source_ip_cidr":["192.168.7.0/24"]}`, // without a fallback, route straight to the connection
		`{"outbound":"failover-nl","source_ip_cidr":["10.0.0.0/24"]}`,
		`{"outbound":"failover-fi","rule_set":["clients-full-fi"]}`,
	} {
		assert.Contains(t, all, want)
	}
	assert.NotContains(t, all, `"failover-us"`, "connection without fallback must not have a selector")

	for name, raw := range out.RuleSets {
		os.WriteFile(filepath.Join(dir, name), raw, 0o600)
	}
	ctx := engine.Context(context.Background())
	opts, err := sjson.UnmarshalExtendedContext[option.Options](ctx, out.SingBox)
	require.NoError(t, err)
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	require.NoError(t, err, "sing-box rejected configuration")
	instance.Close()
}

func TestFailoverTagEligibility(t *testing.T) {
	cfg := &model.Config{
		Connections: []model.Connection{
			{ID: "fallback", Type: model.ConnLink, Link: "socks5://203.0.113.1:1080", Fallback: model.TargetDirect},
			{ID: "disabled", Type: model.ConnLink, Link: "socks5://203.0.113.2:1080", Disabled: true},
			{ID: "feed-off", Type: model.ConnLink, Link: "socks5://203.0.113.3:1080", Subscription: "paused"},
			{ID: "active", Type: model.ConnLink, Link: "socks5://203.0.113.4:1080"},
		},
		Subscriptions: []model.Subscription{{ID: "paused", URL: "https://feed.example/list", Disabled: true}},
	}
	cfg.Defaults()
	out, err := Compile(Input{Config: cfg})
	require.NoError(t, err)
	want := []FailoverChain{
		{ID: "fallback", Tag: "failover-fallback", Chain: []string{"fallback", model.TargetDirect}},
		{ID: "disabled", Tag: "failover-disabled", Chain: []string{model.TargetBlock}},
		{ID: "feed-off", Tag: "failover-feed-off", Chain: []string{model.TargetBlock}},
	}
	assert.Equal(t, want, out.Failover)
}
