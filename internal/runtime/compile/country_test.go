package compile

import (
	"context"
	"encoding/json"
	"net/netip"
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

const countryYAML = `
lan: {interface: br0}
dns: {upstreams: ["https://1.1.1.1/dns-query"]}
connections:
  - {id: fi, type: link, link: "socks5://203.0.113.9:1080"}
groups:
  - {name: Direct banks, target: direct, entries: ["sberbank.ru"]}
  - {name: Except Russia and Belarus, target: fi, countries: [ru, BY], except: true}
  - {name: Country block, target: block, countries: [KP]}
  - {name: Second Russia rule, target: direct, countries: [RU]}
networks:
  - {name: Home, cidr: 192.168.7.0/24, mode: split}
`

func TestExceptCountry(t *testing.T) {
	cfg, err := model.Parse([]byte(countryYAML))
	require.NoError(t, err)
	dir := t.TempDir()
	out, err := Compile(Input{Config: cfg, RuleSetDir: dir})
	require.NoError(t, err)
	assert.Equal(t, []string{"BY", "KP", "RU"}, out.Countries)

	var parsed struct {
		Route struct {
			Rules []map[string]any `json:"rules"`
		} `json:"route"`
	}
	require.NoError(t, json.Unmarshal(out.SingBox, &parsed))
	var got []string
	for _, r := range parsed.Route.Rules {
		b, _ := json.Marshal(r)
		got = append(got, string(b))
	}
	all := strings.Join(got, "\n")
	// Country blocking applies to all sources.
	assert.Contains(t, all, `{"action":"reject","rule_set":["geoip-kp"]}`, "missing country block")
	// The explicit direct domain precedes the country-except rule.
	direct := strings.Index(all, `"rule_set":["group-0"]`)
	except := strings.Index(all, `{"invert":true,"rule_set":["geoip-ru","geoip-by"]}`)
	assert.GreaterOrEqual(t, direct, 0, "allowlist must precede country rule:\n%s", all)
	assert.GreaterOrEqual(t, except, 0, "allowlist must precede country rule:\n%s", all)
	assert.LessOrEqual(t, direct, except, "allowlist must precede country rule (%d, %d):\n%s", direct, except, all)
	// Country-except uses logical AND so invert cannot negate the source condition.
	assert.Contains(t, all, `{"mode":"and","outbound":"fi","rules":[{"source_ip_cidr":["192.168.7.0/24"]},{"invert":true,"rule_set":["geoip-ru","geoip-by"]}],"type":"logical"}`, "missing logical rule for network")

	// sing-box must accept configuration referencing country sets.
	for name, raw := range out.RuleSets {
		os.WriteFile(filepath.Join(dir, name), raw, 0o600)
	}
	os.WriteFile(filepath.Join(dir, "geoip-ru.json"), CountryRuleSet([]netip.Prefix{netip.MustParsePrefix("77.88.0.0/18")}), 0o600)
	os.WriteFile(filepath.Join(dir, "geoip-kp.json"), CountryRuleSet(nil), 0o600)
	os.WriteFile(filepath.Join(dir, "geoip-by.json"), CountryRuleSet(nil), 0o600)
	ctx := engine.Context(context.Background())
	opts, err := sjson.UnmarshalExtendedContext[option.Options](ctx, out.SingBox)
	require.NoError(t, err)
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	require.NoError(t, err, "sing-box rejected configuration")
	instance.Close()
}

// Route non-Russian destinations through the tunnel but Steam directly. Country
// groups are evaluated after explicit domains and addresses, even when the
// country group appears earlier in configuration.
func TestCountryGroupsLast(t *testing.T) {
	cfg, err := model.Parse([]byte(`
lan: {interface: br0}
dns: {upstreams: ["https://1.1.1.1/dns-query"]}
connections:
  - {id: fi, type: link, link: "socks5://203.0.113.9:1080"}
groups:
  - {name: Except Russia, target: fi, countries: [RU], except: true}
  - {name: Steam, target: direct, entries: [steampowered.com, steamcommunity.com, steamcontent.com]}
networks:
  - {name: Home, cidr: 192.168.7.0/24, mode: split}
clients:
  - {name: PC, mac: "aa:bb:cc:dd:ee:01", mode: split}
`))
	require.NoError(t, err)
	out, err := Compile(Input{Config: cfg, RuleSetDir: t.TempDir()})
	require.NoError(t, err)
	var parsed struct {
		Route struct {
			Rules []json.RawMessage `json:"rules"`
		} `json:"route"`
	}
	require.NoError(t, json.Unmarshal(out.SingBox, &parsed))
	// For each source (network or client), the Steam rule (group-1) precedes
	// the country rule and routes directly.
	steam, country := 0, 0
	for _, r := range parsed.Route.Rules {
		var v any
		json.Unmarshal(r, &v)
		b, _ := json.Marshal(v)
		s := string(b)
		switch {
		case strings.Contains(s, `"group-1"`):
			assert.Contains(t, s, `"outbound":"direct"`, "Steam is not routed directly")
			steam++
		case strings.Contains(s, `"geoip-ru"`):
			assert.Greater(t, steam, country, "country rule precedes Steam: %s", s)
			country++
		}
	}
	assert.NotZero(t, steam, "Steam rules %d, country rules %d", steam, country)
	assert.Equal(t, steam, country, "Steam rules %d, country rules %d", steam, country)
}

func TestReorderOverlappingSplitGroups(t *testing.T) {
	cfg, err := model.Parse([]byte(`
connections:
  - {id: work, type: link, link: "socks5://203.0.113.9:1080"}
groups:
  - {name: Russian domains, target: direct, entries: ["*.ru"]}
  - {name: Country, target: direct, countries: [RU]}
  - {name: Block ads, target: block, entries: [ads.example]}
  - {name: Work exception, target: work, entries: [work.example.ru]}
networks:
  - {name: Home, cidr: 192.168.7.0/24, mode: split}
clients:
  - {name: Laptop, mac: "02:00:00:00:00:01", ip: 192.168.7.42, mode: split}
`))
	require.NoError(t, err)
	assertOrder := func(first, second string) {
		t.Helper()
		out, err := Compile(Input{Config: cfg, RuleSetDir: t.TempDir()})
		require.NoError(t, err)
		var parsed struct {
			Route struct {
				Rules []json.RawMessage `json:"rules"`
			} `json:"route"`
		}
		require.NoError(t, json.Unmarshal(out.SingBox, &parsed))
		for _, source := range []string{`"clients-split"`, `"192.168.7.0/24"`} {
			var routes []string
			for _, raw := range parsed.Route.Rules {
				r := string(raw)
				if !strings.Contains(r, source) || (!strings.Contains(r, `"group-0"`) && !strings.Contains(r, `"group-3"`)) {
					continue
				}
				var rule struct {
					Outbound string `json:"outbound"`
				}
				require.NoError(t, json.Unmarshal(raw, &rule))
				routes = append(routes, rule.Outbound)
			}
			assert.Equal(t, []string{first, second}, routes, "%s: overlapping rule precedence", source)
		}
	}
	assertOrder("direct", "work")
	cfg.Groups[0], cfg.Groups[3] = cfg.Groups[3], cfg.Groups[0]
	assertOrder("work", "direct")
}

// Category groups reference geocat-<label> sets and may combine labels with countries.
func TestCategoryGroups(t *testing.T) {
	cfg, err := model.Parse([]byte(`
lan: {interface: br0}
dns: {upstreams: ["https://1.1.1.1/dns-query"]}
geoip: {databases: [{id: runetfreedom-ru, enabled: true}]}
connections:
  - {id: fi, type: link, link: "socks5://203.0.113.9:1080"}
groups:
  - {name: Blocked, target: fi, categories: [ru-blocked, RE-FILTER]}
  - {name: All except Russia, target: fi, countries: [RU], categories: [RU-WHITELIST], except: true}
networks:
  - {name: Home, cidr: 192.168.7.0/24, mode: split}
`))
	require.NoError(t, err)
	out, err := Compile(Input{Config: cfg, RuleSetDir: t.TempDir()})
	require.NoError(t, err)
	require.Equal(t, []string{"RE-FILTER", "RU-BLOCKED", "RU-WHITELIST"}, out.Categories)
	require.Equal(t, []string{"RU"}, out.Countries)
	sb := string(out.SingBox)
	for _, want := range []string{`"geocat-ru-blocked"`, `"geocat-re-filter"`, `"geocat-ru-whitelist"`, `geocat-ru-whitelist.json`} {
		assert.Contains(t, sb, want, "missing %s in sing-box config", want)
	}
	// Categories need an enabled category database; a country database is not enough.
	cfg.GeoIP.Databases = []model.GeoIPDatabase{{ID: "dbip", Enabled: true}}
	require.ErrorContains(t, cfg.Validate(), "category database", "want error without category database")
}
