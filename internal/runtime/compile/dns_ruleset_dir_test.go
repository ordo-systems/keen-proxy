package compile

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCompileDNSRuleSetDirSeparation(t *testing.T) {
	cfg, err := model.Parse([]byte(testYAML))
	require.NoError(t, err)
	cfg.Groups = append(cfg.Groups,
		model.Group{Name: "Geo", Target: "fi", Countries: []string{"US"}, Categories: []string{"video"}},
	)

	ruleDir := "/opt/var/lib/keenproxy/rule-sets"
	dnsDir := "/var/run/keenproxy/dns-rule-sets"

	t.Run("separate DNSRuleSetDir", func(t *testing.T) {
		out, err := Compile(Input{
			Config:        cfg,
			RuleSetDir:    ruleDir,
			DNSRuleSetDir: dnsDir,
		})
		require.NoError(t, err)

		var doc struct {
			Route struct {
				RuleSet []struct {
					Type string `json:"type"`
					Tag  string `json:"tag"`
					Path string `json:"path"`
				} `json:"rule_set"`
			} `json:"route"`
		}
		require.NoError(t, json.Unmarshal(out.SingBox, &doc))

		var sawDNS, sawGeo, sawClient bool
		for _, rs := range doc.Route.RuleSet {
			if rs.Type != "local" {
				continue
			}
			switch {
			case strings.HasPrefix(rs.Tag, "dns-"):
				sawDNS = true
				assert.Equal(t, dnsDir, filepath.Dir(rs.Path), "dns rule-set %s must use DNSRuleSetDir", rs.Tag)
			case strings.HasPrefix(rs.Tag, CountryTagPrefix), strings.HasPrefix(rs.Tag, CategoryTagPrefix):
				sawGeo = true
				assert.Equal(t, ruleDir, filepath.Dir(rs.Path), "geo rule-set %s must remain in RuleSetDir", rs.Tag)
			case strings.HasPrefix(rs.Tag, "clients-"):
				sawClient = true
				assert.Equal(t, ruleDir, filepath.Dir(rs.Path), "client rule-set %s must remain in RuleSetDir", rs.Tag)
			}
		}
		assert.True(t, sawDNS, "expected at least one dns-* rule-set")
		assert.True(t, sawGeo, "expected at least one geo rule-set")
		assert.True(t, sawClient, "expected at least one clients-* rule-set")
	})

	t.Run("empty DNSRuleSetDir defaults to RuleSetDir", func(t *testing.T) {
		out, err := Compile(Input{
			Config:     cfg,
			RuleSetDir: ruleDir,
		})
		require.NoError(t, err)

		var doc struct {
			Route struct {
				RuleSet []struct {
					Type string `json:"type"`
					Tag  string `json:"tag"`
					Path string `json:"path"`
				} `json:"rule_set"`
			} `json:"route"`
		}
		require.NoError(t, json.Unmarshal(out.SingBox, &doc))

		var sawDNS bool
		for _, rs := range doc.Route.RuleSet {
			if rs.Type == "local" && strings.HasPrefix(rs.Tag, "dns-") {
				sawDNS = true
				assert.Equal(t, ruleDir, filepath.Dir(rs.Path), "dns rule-set %s must default to RuleSetDir", rs.Tag)
			}
		}
		assert.True(t, sawDNS, "expected at least one dns-* rule-set")
	})
}
