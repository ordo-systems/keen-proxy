package compile

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/srs"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route/rule"
	sjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
)

func TestNativeRuleSetsAbsentFromLegacyRouting(t *testing.T) {
	cfg, err := model.Parse([]byte(testYAML))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Groups = append(cfg.Groups, model.Group{Name: "Disabled", Target: model.TargetDirect, Disabled: true})
	in := Input{Config: cfg, RuleSetDir: "/synthetic/rules"}
	legacy, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	cfg.NativeRuleSets = []model.NativeRuleSet{
		{ID: "unused", Name: "Unused", Digest: fmt.Sprintf("%064x", 1)},
		{ID: "disabled", Name: "Disabled", Digest: fmt.Sprintf("%064x", 2)},
	}
	cfg.Groups[len(cfg.Groups)-1].NativeRuleSets = []string{"disabled"}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if got, err := Compile(in); err != nil || !reflect.DeepEqual(got, legacy) {
		t.Fatalf("inactive native sources changed the legacy compiler output: %v", err)
	}
}

func TestNativeRuleSetPrioritiesAndScope(t *testing.T) {
	cfg, err := model.Parse([]byte(`
connections:
  - {id: manual, type: link, link: "socks5://203.0.113.1:1080"}
  - {id: native-first, type: link, link: "socks5://203.0.113.2:1080"}
  - {id: native-second, type: link, link: "socks5://203.0.113.3:1080"}
  - {id: geo, type: link, link: "socks5://203.0.113.4:1080"}
  - {id: full, type: link, link: "socks5://203.0.113.5:1080"}
ndms_profiles: [{id: first}, {id: second}]
groups:
  - {name: Disabled, target: direct, disabled: true}
  - {name: Geo first in config, target: geo, countries: [RU]}
  - {name: First native, target: native-first, ndms_profiles: [first]}
  - {name: Explicit after native, target: manual, entries: [manual.example, cache.example], ndms_profiles: [first, second]}
  - {name: Second native, target: native-second, ndms_profiles: [second]}
  - {name: Global block, target: block, entries: [blocked.example]}
networks:
  - {cidr: 192.0.2.0/24, mode: split}
  - {cidr: 198.51.100.0/25, mode: full, target: full}
  - {cidr: 198.51.100.128/25, mode: "off"}
clients:
  - {mac: "02:00:00:00:00:03", ip: 203.0.113.13, mode: split}
  - {mac: "02:00:00:00:00:04", ip: 192.0.2.14, mode: full, target: full}
  - {mac: "02:00:00:00:00:05", ip: 192.0.2.15, mode: "off"}
`))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	item := func(opts option.DefaultHeadlessRule) option.HeadlessRule {
		return option.HeadlessRule{Type: C.RuleTypeDefault, DefaultOptions: opts}
	}
	shared := writeNativeRuleSet(t, dir, "shared",
		item(option.DefaultHeadlessRule{Domain: []string{"ai.google.dev", "manual.example", "blocked.example"}}),
		item(option.DefaultHeadlessRule{DomainSuffix: []string{"native-suffix.example"}}),
		item(option.DefaultHeadlessRule{DomainRegex: []string{`^[a-z0-9-]+\.approved\.azure\.example$`}}),
		item(option.DefaultHeadlessRule{DomainKeyword: []string{"native-keyword"}}),
		item(option.DefaultHeadlessRule{IPCIDR: []string{"198.51.100.10/32", "198.51.100.11/32", "10.0.0.0/8"}}),
		option.HeadlessRule{Type: C.RuleTypeLogical, LogicalOptions: option.LogicalHeadlessRule{Mode: C.LogicalTypeAnd, Rules: []option.HeadlessRule{
			item(option.DefaultHeadlessRule{DomainSuffix: []string{"logic.example"}}),
			item(option.DefaultHeadlessRule{Domain: []string{"skipped.logic.example"}, Invert: true}),
		}}},
	)
	alias := shared
	alias.ID, alias.URL = "alias", "https://files.example/shared.srs"
	extra := writeNativeRuleSet(t, dir, "extra", item(option.DefaultHeadlessRule{Domain: []string{"extra.example"}}))
	cached := map[string][]string{"cache.example": {"198.51.100.10"}}
	dnsFallback := DNSRuleSets(cfg, cached)
	cfg.NativeRuleSets = []model.NativeRuleSet{shared, alias, extra}
	cfg.Groups[2].NativeRuleSets = []string{shared.ID}
	cfg.Groups[4].NativeRuleSets = []string{shared.ID, alias.ID, extra.ID}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if MatchesDomain(cfg, "ai.google.dev") || !reflect.DeepEqual(DNSRuleSets(cfg, cached), dnsFallback) {
		t.Fatal("native routing changed the DNS matcher or DNS-to-IP fallback")
	}

	out, err := Compile(Input{
		Config:           cfg,
		RuleSetDir:       dir,
		NativeRuleSetDir: dir,
		NDMSMembers: map[string]string{
			"02:00:00:00:00:01": "first",
			"02:00:00:00:00:02": "second",
		},
		Neighbors: devices.Neighbors{Unique: map[string]devices.ARPBinding{
			"02:00:00:00:00:01": {IP: netip.MustParseAddr("192.0.2.11")},
			"02:00:00:00:00:02": {IP: netip.MustParseAddr("192.0.2.12")},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	maps.Copy(out.RuleSets, dnsFallback)
	out.RuleSets["geoip-ru.json"] = CountryRuleSet([]netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")})
	for name, raw := range out.RuleSets {
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctx := engine.Context(t.Context())
	opts, err := sjson.UnmarshalExtendedContext[option.Options](ctx, out.SingBox)
	if err != nil {
		t.Fatal(err)
	}
	paths := map[string]int{}
	for _, set := range opts.Route.RuleSet {
		if set.Type == C.RuleSetTypeLocal && set.Format == C.RuleSetFormatBinary {
			paths[set.LocalOptions.Path]++
		}
	}
	if len(paths) != 2 || paths[model.NativeRuleSetPath(dir, shared.Digest)] != 1 || paths[model.NativeRuleSetPath(dir, extra.Digest)] != 1 {
		t.Fatalf("expected one local binary declaration per used digest, got %v", paths)
	}
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = instance.Close() })
	rules := instance.Router().Rules()
	for _, r := range rules {
		if err := r.Start(); err != nil {
			t.Fatal(err)
		}
	}

	const ordinary, otherDest = "192.0.2.20", "203.0.113.20"
	for _, tc := range []struct{ name, source, dest, host, outbound string }{
		{"explicit beats native", ordinary, otherDest, "manual.example", "manual"},
		{"DNS fallback beats native and Geo", ordinary, "198.51.100.10", "", "manual"},
		{"DNS fallback still requires no domain", ordinary, "198.51.100.10", "unrelated.example", "native-first"},
		{"native CIDR beats Geo", ordinary, "198.51.100.11", "", "native-first"},
		{"Geo still follows native", ordinary, "198.51.100.12", "", "geo"},
		{"exact uses first configured native group", ordinary, otherDest, "ai.google.dev", "native-first"},
		{"no subdomain expansion", ordinary, otherDest, "unlisted.ai.google.dev", "direct"},
		{"suffix", ordinary, otherDest, "host.native-suffix.example", "native-first"},
		{"regex", ordinary, otherDest, "test.approved.azure.example", "native-first"},
		{"unrelated Azure", ordinary, otherDest, "test.azure.example", "direct"},
		{"keyword", ordinary, otherDest, "www.native-keyword.example", "native-first"},
		{"logical and", ordinary, otherDest, "allowed.logic.example", "native-first"},
		{"logical invert", ordinary, otherDest, "skipped.logic.example", "direct"},
		{"client Split without a network", "203.0.113.13", otherDest, "ai.google.dev", "native-first"},
		{"NDMS first policy", "192.0.2.11", otherDest, "ai.google.dev", "native-first"},
		{"NDMS second reuses source, not first target", "192.0.2.12", otherDest, "ai.google.dev", "native-second"},
		{"second attached source is an alternative", "192.0.2.12", otherDest, "extra.example", "native-second"},
		{"NDMS cannot match unassigned native group", "192.0.2.11", otherDest, "extra.example", "direct"},
		{"outside sources do not match native", "203.0.113.99", otherDest, "allowed.logic.example", "direct"},
		{"client Full overrides split network", "192.0.2.14", otherDest, "ai.google.dev", "full"},
		{"client Off overrides split network", "192.0.2.15", otherDest, "ai.google.dev", "direct"},
		{"network Full unchanged", "198.51.100.25", otherDest, "ai.google.dev", "full"},
		{"network Off unchanged", "198.51.100.200", otherDest, "ai.google.dev", "direct"},
		{"private direct beats native", ordinary, "10.0.0.10", "ai.google.dev", "direct"},
		{"global block beats native", ordinary, otherDest, "blocked.example", "reject"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			meta := adapter.InboundContext{
				Source:      M.Socksaddr{Addr: netip.MustParseAddr(tc.source)},
				Destination: M.Socksaddr{Addr: netip.MustParseAddr(tc.dest)},
				Domain:      tc.host,
			}
			got := opts.Route.Final
			for _, r := range rules {
				meta.ResetRuleCache()
				if !adapter.IsFinalAction(r.Action()) || !r.Match(&meta) {
					continue
				}
				got = r.Action().Type()
				if action, ok := r.Action().(*rule.RuleActionRoute); ok {
					got = action.Outbound
				}
				break
			}
			if got != tc.outbound {
				t.Fatalf("route = %q, want %q", got, tc.outbound)
			}
		})
	}
}

func writeNativeRuleSet(t *testing.T, dir, id string, rules ...option.HeadlessRule) model.NativeRuleSet {
	t.Helper()
	var data bytes.Buffer
	if err := srs.Write(&data, option.PlainRuleSet{Rules: rules}, C.RuleSetVersion3); err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(data.Bytes()))
	path := model.NativeRuleSetPath(dir, digest)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return model.NativeRuleSet{ID: id, Name: id, Digest: digest}
}
