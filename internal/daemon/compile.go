package daemon

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/ordo-systems/keen-proxy/internal/compile"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
)

// compileLocked compiles configuration and writes local rule-sets while d.mu
// is held. sing-box loads the files at startup and watches subsequent changes.
func (d *Daemon) compileLocked(protected []netip.Prefix) (compile.Output, error) {
	topology := d.topology
	topology.ProtectedPrefixes = protected
	out, err := d.compileRuntimeConfigLocked(d.cfg, topology, d.ndms.acceptedFor(d.cfg), d.currentScopeGuard())
	if err != nil {
		return out, err
	}
	return out, d.publishCompiledLocked(out)
}

func (d *Daemon) compileConfigLocked(cfg *model.Config, topology netfilter.Topology, routing ndmsRouting) (compile.Output, error) {
	return d.compileWithTopologyLocked(cfg, topology, routing, nil, compile.ScopeGuardNone)
}

func (d *Daemon) compileRuntimeConfigLocked(cfg *model.Config, topology netfilter.Topology, routing ndmsRouting, guard compile.ScopeGuard) (compile.Output, error) {
	return d.compileWithTopologyLocked(cfg, topology, routing, d.installedScope.OpenWrtScope, guard)
}

func (d *Daemon) compileWithTopologyLocked(cfg *model.Config, topology netfilter.Topology, routing ndmsRouting, acceptedScope *netfilter.OpenWrtScopePlan, guard compile.ScopeGuard) (compile.Output, error) {
	return compile.Compile(compile.Input{
		Config: cfg, Neighbors: d.neighbors, RuleSetDir: d.opt.RuleSetDir,
		NDMSMembers:       routing.members,
		ProtectedPrefixes: topology.ProtectedPrefixes, IngressInterfaces: topology.Ingress.Interfaces,
		AcceptedScope: acceptedScope, ScopeGuard: guard,
	})
}

func (d *Daemon) publishCompiledLocked(out compile.Output) error {
	if err := os.MkdirAll(d.opt.RuleSetDir, 0o755); err != nil {
		return err
	}
	for name, raw := range out.RuleSets {
		if strings.HasPrefix(name, "dns-") {
			continue
		}
		if err := writeFile(filepath.Join(d.opt.RuleSetDir, name), raw, 0o644); err != nil {
			return err
		}
	}
	if err := d.writeCountrySetsLocked(out.Countries); err != nil {
		return err
	}
	if err := d.writeCategorySetsLocked(out.Categories); err != nil {
		return err
	}
	d.writeDNSLocked()
	if d.domainError != "" {
		return fmt.Errorf("DNS rule-sets: %s", d.domainError)
	}
	d.serverHosts = out.ServerHosts
	d.chains = out.Failover
	d.subChains = out.Subscriptions
	d.pruneClientClassFiles(out.RuleSets)
	return nil
}
