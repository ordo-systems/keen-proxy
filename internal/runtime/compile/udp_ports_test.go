package compile

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/option"
	sjson "github.com/sagernet/sing/common/json"
	"github.com/stretchr/testify/require"
)

func TestUDPPortGroupLeavesFirewallAndDNSUnchanged(t *testing.T) {
	cfg, err := model.Parse([]byte(testYAML))
	require.NoError(t, err)
	dir := t.TempDir()
	in := Input{Config: cfg, RuleSetDir: dir}
	base, err := Compile(in)
	require.NoError(t, err)
	records := map[string][]string{"youtube.com": {"198.51.100.1"}}
	dns := DNSRuleSets(cfg, records)
	cfg.Groups = append(cfg.Groups, model.Group{Name: "UDP", Target: "fi", UDPPorts: []string{"3478", "50000-50100", "65535"}})
	require.NoError(t, cfg.Validate())
	active, err := Compile(in)
	require.NoError(t, err)
	require.Equal(t, base.Plan, active.Plan, "UDP group changed firewall artifacts")
	require.Equal(t, base.RuleSets, active.RuleSets, "UDP group changed client class artifacts")
	require.Equal(t, dns, DNSRuleSets(cfg, records), "UDP group changed DNS artifacts")
	for _, sets := range []map[string][]byte{active.RuleSets, dns} {
		for name, raw := range sets {
			require.NoError(t, os.WriteFile(filepath.Join(dir, name), raw, 0o600))
		}
	}
	ctx := engine.Context(context.Background())
	opts, err := sjson.UnmarshalExtendedContext[option.Options](ctx, active.SingBox)
	require.NoError(t, err)
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	require.NoError(t, err, "sing-box rejected UDP rule")
	instance.Close()
	cfg.Groups[len(cfg.Groups)-1].Disabled = true
	disabled, err := Compile(in)
	require.NoError(t, err)
	require.Equal(t, base, disabled, "disabled UDP group changed runtime configuration")
}
