package daemon

import (
	"encoding/json"
	"net"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/domain/stats"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRouteRecordsDestinationPort(t *testing.T) {
	j := journal.New(journal.Options{})
	d := &Daemon{journals: journal.Set{journal.Routes: j}}
	d.live.Store(&model.Config{})
	d.onRoute(adapter.InboundContext{Destination: M.SocksaddrFrom(netip.MustParseAddr("203.0.113.1"), 443)}, nil,
		stats.RouteSelection{Routed: "direct", Member: "direct", Leaf: "direct"})
	p := j.Find(journal.Query{}, nil)
	raw, _ := json.Marshal(p.Entries[0])
	var got map[string]any
	_ = json.Unmarshal(raw, &got)
	require.Equal(t, float64(443), got["destination_port"], "destination port lost: %s", raw)
}

type routeRuleText struct {
	adapter.Rule
	text string
}

func (r routeRuleText) String() string { return r.text }

func TestRouteDirectSourceUsesLogicalOutbound(t *testing.T) {
	holdMemoryLimit(t)
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)
	const address = "192.0.2.78"
	// Force allocation away from an actual connection ID that exactly matches
	// the default spelling of a generated Direct tag.
	const lookalike = "direct-source-192.0.2.78_"
	const failoverLookalike = "failover-legitimate"
	d.readDirectSources = func() ([]DirectSourceAddress, error) {
		return []DirectSourceAddress{{Address: address, Interface: "eth3"}}, nil
	}
	cfg := quietConfig(t)
	cfg.Clients = []model.Client{{Name: "Client", MAC: "02:00:00:00:00:01", IP: "198.51.100.10", Mode: model.ModeSplit, DirectSourceIPv4: address}}
	cfg.Groups = []model.Group{{Name: "Work", Target: "primary", Entries: []string{"work.example"}}}
	cfg.Connections = []model.Connection{
		{ID: "primary", Name: "Primary", Type: model.ConnSingBox, Fallback: model.TargetDirect,
			Outbound: map[string]any{"type": "selector", "outbounds": []string{"primary-exit"}}},
		{ID: "primary-exit", Type: model.ConnLink, Link: "socks5://203.0.113.1:1080"},
		{ID: lookalike, Type: model.ConnLink, Link: "socks5://203.0.113.2:1080"},
		{ID: failoverLookalike, Type: model.ConnLink, Link: "socks5://203.0.113.3:1080"},
	}
	require.NoError(t, d.Apply(t.Context(), cfg))
	chains := d.failover.chainsLocked()
	require.Len(t, chains, 1, "missing bound selector for configured fallback: %+v", chains)
	require.Len(t, chains[0].BoundDirect, 1, "missing bound selector for configured fallback: %+v", chains)
	bound := chains[0].BoundDirect[0]
	out, err := compile.Compile(compile.Input{Config: cfg, RuleSetDir: d.opt.RuleSetDir})
	require.NoError(t, err)
	require.Len(t, out.DirectClassBases, 1, "expected one bound client class, got %v", out.DirectClassBases)
	var class string
	for tag := range out.DirectClassBases {
		class = tag
	}
	record := func(tag, domain, raw, wantTag, wantRule string, chain ...adapter.Outbound) {
		t.Helper()
		out, _, ok := d.eng.Outbound(tag)
		require.True(t, ok, "engine has no outbound %q", tag)
		var rule adapter.Rule
		if raw != "" {
			rule = routeRuleText{text: raw}
		}
		in, peer := net.Pipe()
		defer peer.Close()
		defer d.stats.RoutedConnection(t.Context(), in, adapter.InboundContext{
			Domain: domain, Network: "tcp", OutboundChain: chain,
		}, rule, out).Close()
		entries := d.Journal(journal.Routes).Find(journal.Query{}, nil).Entries
		require.NotEmpty(t, entries, "route %s: got %+v, want outbound %q and rule %q", domain, entries, wantTag, wantRule)
		require.Equal(t, domain, entries[0].Host, "route %s: got %+v", domain, entries)
		require.Equal(t, wantTag, entries[0].Outbound, "route %s: got %+v", domain, entries)
		require.Equal(t, wantRule, entries[0].Rule, "route %s: got %+v", domain, entries)
	}
	const plainRule = "no rule matched — direct"
	const splitRule = "device: group \u00abWork\u00bb"
	rawGroup := "rule_set=" + class + " && rule_set=group-0"
	record(bound.Tag, "healthy.example", rawGroup, "primary-exit", splitRule)
	// The core captured the primary path before a selector switch, but
	// tracking happens afterward. This flow should still be attributed to it.
	var captured []adapter.Outbound
	for _, tag := range []string{bound.Tag, "primary", "primary-exit"} {
		selected, _, ok := d.eng.Outbound(tag)
		require.True(t, ok, "cannot capture outbound %q", tag)
		captured = append(captured, selected)
	}
	require.True(t, d.eng.Select(bound.Tag, bound.Direct), "could not select the real bound Direct fallback")
	record(bound.Tag, "captured.example", rawGroup, "primary-exit", splitRule, captured...)
	record(bound.Tag, "fallback.example", rawGroup, "direct", splitRule+" \u00b7 fallback: \u00abPrimary\u00bb is unavailable")
	record(bound.Direct, "bound.example", "rule_set="+class, "direct", "device: no group matched \u2014 direct")
	record("direct", "system.example", "", "direct", plainRule)
	record(lookalike, "lookalike.example", "", lookalike, plainRule)
	record(failoverLookalike, "ordinary.example", "", failoverLookalike, plainRule)
	_, total := d.Hosts("direct", "", 0)
	assert.Equal(t, 3, total, "Direct host count should include the two bound exits and system Direct")
	_, total = d.Hosts(lookalike, "", 0)
	assert.Equal(t, 1, total, "lookalike connection host count")
	_, total = d.Hosts(bound.Direct, "", 0)
	assert.Equal(t, 0, total, "generated tag was counted as a separate tunnel")
}

func TestRouteBoundFullDirectIsNotExcluded(t *testing.T) {
	cfg := &model.Config{Clients: []model.Client{
		{Name: "Full Direct", MAC: "02:00:00:00:00:01", IP: "198.51.100.10", Mode: model.ModeFull, Target: model.TargetDirect,
			DirectSourceIPv4: "192.0.2.78"},
		{Name: "Native forwarding", MAC: "02:00:00:00:00:02", IP: "198.51.100.11", Mode: model.ModeOff},
	}}
	cfg.Defaults()
	out, err := compile.Compile(compile.Input{Config: cfg, RuleSetDir: t.TempDir()})
	require.NoError(t, err)
	require.Len(t, out.DirectClassBases, 1, "expected one bound class, got %v", out.DirectClassBases)
	require.Len(t, out.DirectSourceTags, 1, "expected one bound leaf, got %v", out.DirectSourceTags)
	var class, leaf string
	for tag := range out.DirectClassBases {
		class = tag
	}
	for tag := range out.DirectSourceTags {
		leaf = tag
	}
	d := &Daemon{cfg: cfg, journals: journal.Set{journal.Routes: journal.New(journal.Options{})}}
	d.stageRouteMetadataLocked(out)
	d.publishRouteMetadataLocked()
	for _, tc := range []struct{ class, leaf, want string }{
		{class, leaf, "device in full Direct mode"},
		{"clients-off", "direct", "device excluded"},
	} {
		d.onRoute(adapter.InboundContext{Domain: "client.example"}, routeRuleText{text: "rule_set=" + tc.class},
			stats.RouteSelection{Routed: tc.leaf, Member: tc.leaf, Leaf: tc.leaf})
		e := d.Journal(journal.Routes).Find(journal.Query{}, nil).Entries[0]
		assert.Equal(t, tc.want, e.Rule, "class %q rule", tc.class)
		assert.Equal(t, "direct", e.Outbound, "class %q outbound", tc.class)
	}
}

func TestRouteMetadataRemainsWithAdmittedCore(t *testing.T) {
	const oldTag = "direct-source-192.0.2.78_"
	const class = "bound-client"
	d := &Daemon{
		cfg:      &model.Config{Groups: []model.Group{{Name: "Previous"}}},
		journals: journal.Set{journal.Routes: journal.New(journal.Options{})},
	}
	d.stageRouteMetadataLocked(compile.Output{
		DirectSourceTags: map[string]model.DirectSource{oldTag: {IPv4: "192.0.2.78"}},
		DirectClassBases: map[string]string{class: "clients-split"},
	})
	d.publishRouteMetadataLocked()
	// Preparing another core must not change how the old one is observed.
	// This new config has an ordinary connection reusing the old physical tag.
	d.cfg = &model.Config{
		Connections: []model.Connection{{ID: oldTag}},
		Groups:      []model.Group{{Name: "Candidate"}},
	}
	d.stageRouteMetadataLocked(compile.Output{})
	record := func(domain, raw, wantTag, wantRule string) {
		t.Helper()
		got := d.onRoute(adapter.InboundContext{Domain: domain}, routeRuleText{text: raw},
			stats.RouteSelection{Routed: oldTag, Member: oldTag, Leaf: oldTag})
		entries := d.Journal(journal.Routes).Find(journal.Query{}, nil).Entries
		require.Equal(t, wantTag, got, "recorded tag")
		require.NotEmpty(t, entries, "want %q and %q", wantTag, wantRule)
		require.Equal(t, wantTag, entries[0].Outbound, "entries=%+v", entries)
		require.Equal(t, wantRule, entries[0].Rule, "entries=%+v", entries)
	}
	record("previous.example", "rule_set="+class+" && rule_set=group-0", "direct", "device: group \u00abPrevious\u00bb")
	d.publishRouteMetadataLocked()
	record("candidate.example", "rule_set=group-0", oldTag, "group \u00abCandidate\u00bb")
}
