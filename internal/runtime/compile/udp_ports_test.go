package compile

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/option"
	sjson "github.com/sagernet/sing/common/json"
)

func TestUDPPortGroupLeavesFirewallAndDNSUnchanged(t *testing.T) {
	cfg, err := model.Parse([]byte(testYAML))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	in := Input{Config: cfg, RuleSetDir: dir}
	base, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	records := map[string][]string{"youtube.com": {"198.51.100.1"}}
	dns := DNSRuleSets(cfg, records)
	cfg.Groups = append(cfg.Groups, model.Group{Name: "UDP", Target: "fi", UDPPorts: []string{"3478", "50000-50100", "65535"}})
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	active, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(base.Plan, active.Plan) || !reflect.DeepEqual(base.RuleSets, active.RuleSets) || !reflect.DeepEqual(dns, DNSRuleSets(cfg, records)) {
		t.Fatal("UDP group changed firewall, client class, or DNS artifacts")
	}
	for _, sets := range []map[string][]byte{active.RuleSets, dns} {
		for name, raw := range sets {
			if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	ctx := engine.Context(context.Background())
	opts, err := sjson.UnmarshalExtendedContext[option.Options](ctx, active.SingBox)
	if err != nil {
		t.Fatal(err)
	}
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatalf("sing-box rejected UDP rule: %v", err)
	}
	instance.Close()
	cfg.Groups[len(cfg.Groups)-1].Disabled = true
	disabled, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(base, disabled) {
		t.Fatal("disabled UDP group changed runtime configuration")
	}
}
