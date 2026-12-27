package daemon

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"golang.org/x/sys/unix"
)

// compileLocked compiles configuration and writes local rule-sets while d.mu
// is held. sing-box loads the files at startup and watches subsequent changes.
func (d *Daemon) compileLocked(protected []netip.Prefix) (compile.Output, error) {
	topo := d.topology
	topo.ProtectedPrefixes = protected
	out, err := d.compileRuntimeConfigLocked(d.cfg, topo, d.ndms.acceptedFor(d.cfg), d.currentScopeGuard())
	if err != nil {
		return out, err
	}
	return out, d.publishCompiledLocked(out)
}

func (d *Daemon) compileConfigLocked(cfg *model.Config, topo topology.Topology, routing ndmsRouting) (compile.Output, error) {
	return d.compileWithTopologyLocked(cfg, topo, routing, nil, compile.ScopeGuardNone)
}

func (d *Daemon) compileRuntimeConfigLocked(cfg *model.Config, topo topology.Topology, routing ndmsRouting, guard compile.ScopeGuard) (compile.Output, error) {
	return d.compileWithTopologyLocked(cfg, topo, routing, d.installedScope.OpenWrtScope, guard)
}

func (d *Daemon) compileWithTopologyLocked(cfg *model.Config, topo topology.Topology, routing ndmsRouting, acceptedScope *netfilter.OpenWrtScopePlan, guard compile.ScopeGuard) (compile.Output, error) {
	return compile.Compile(compile.Input{
		Config: cfg, Neighbors: d.neighbors, RuleSetDir: d.opt.RuleSetDir,
		DNSRuleSetDir:     d.dnsRuleSetDir(),
		NativeRuleSetDir:  d.nativeSRSDir,
		NDMSMembers:       routing.members,
		ProtectedPrefixes: topo.ProtectedPrefixes, IngressInterfaces: topo.Ingress.Interfaces,
		AcceptedScope: acceptedScope, ScopeGuard: guard,
	})
}

func (d *Daemon) publishCompiledLocked(out compile.Output) error {
	if err := os.MkdirAll(d.opt.RuleSetDir, 0o755); err != nil {
		return err
	}
	for name, raw := range out.RuleSets {
		if compile.IsDNSRuleSetFilename(name) {
			continue
		}
		if err := writeFile(d.opt.RuleSetDir, name, raw, 0o644); err != nil {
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
	d.apply.setServerHostsLocked(out.ServerHosts)
	d.failover.setChainsLocked(out.Failover)
	d.subscriptions.setChainsLocked(out.Subscriptions)
	d.stageRouteMetadataLocked(out)
	d.pruneClientClassFiles(out.RuleSets)
	return nil
}

// routeMetadata represents one engine generation. Matching and accounting use
// the same immutable snapshot without taking the daemon lock.
type routeMetadata struct {
	cfg                *model.Config
	directLeaves       map[string]bool
	heads              map[string]string
	classBases         map[string]string
	boundClientMembers map[string][]string
}

func (d *Daemon) stageRouteMetadataLocked(out compile.Output) {
	meta := &routeMetadata{
		cfg: d.cfg, classBases: maps.Clone(out.DirectClassBases),
		boundClientMembers: out.BoundClientMembers,
	}
	if len(out.DirectSourceTags) > 0 {
		meta.directLeaves = make(map[string]bool, len(out.DirectSourceTags))
		for tag := range out.DirectSourceTags {
			meta.directLeaves[tag] = true
		}
	}
	if len(out.Failover) > 0 || len(out.DirectSelectorHeads) > 0 {
		// Size the hint from one collection so a summed length cannot overflow.
		meta.heads = make(map[string]string, len(out.DirectSelectorHeads))
		maps.Copy(meta.heads, out.DirectSelectorHeads)
		for _, chain := range out.Failover {
			meta.heads[chain.Tag] = chain.ID
		}
	}
	d.apply.stageRouteMetadataLocked(meta)
}

// publishRouteMetadataLocked makes prepared metadata visible only after a core
// replacement has retired the old instance, or when the graph did not change.
func (d *Daemon) publishRouteMetadataLocked() {
	var sources map[netip.Addr]struct{}
	if meta := d.apply.stagedRouteMetadataLocked(); meta != nil {
		for _, members := range meta.boundClientMembers {
			for _, prefix := range members {
				if sources == nil {
					sources = make(map[netip.Addr]struct{})
				}
				sources[netip.MustParsePrefix(prefix).Addr()] = struct{}{}
			}
		}
	}
	d.eng.TrackBoundSources(sources)
	d.apply.publishRouteMetadataLocked()
}

func (d *Daemon) pruneClientClassFiles(ruleSets map[string][]byte) {
	d.pruneRuleSetFiles(func(dirFD int, name string) bool {
		if _, active := ruleSets[name]; active {
			return false
		}
		if compile.IsPrunableClientRuleSetFilename(name) {
			return true
		}
		// Old class filenames accepted arbitrary IDs. Only remove a proven
		// duplicate of a replacement that has already been published.
		id, legacy := compile.LegacyFullClientRuleSetID(name)
		if !legacy {
			return false
		}
		raw, replaced := ruleSets[compile.FullClientRuleSetFilename(id)]
		return replaced && sameFileContentsAt(dirFD, name, raw)
	})
}

// pruneRuleSetFiles works relative to a pinned directory and only unlinks
// regular, recognized children. Unlink cannot delete a directory. It reports
// whether the directory scan and every required removal succeeded.
func (d *Daemon) pruneRuleSetFiles(remove func(dirFD int, name string) bool) bool {
	return d.pruneRuleSetFilesIn(d.opt.RuleSetDir, remove)
}

func (d *Daemon) pruneRuleSetFilesIn(path string, remove func(dirFD int, name string) bool) bool {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		if d.log != nil {
			d.log.Warn("open rule set dir for pruning", "dir", path, "err", err)
		}
		return false
	}
	dir := os.NewFile(uintptr(fd), path)
	defer dir.Close()
	entries, err := dir.ReadDir(-1)
	if err != nil {
		if d.log != nil {
			d.log.Warn("read rule set dir for pruning", "dir", path, "err", err)
		}
		return false
	}
	ok := true
	for _, entry := range entries {
		name := entry.Name()
		if !entry.Type().IsRegular() || !remove(fd, name) {
			continue
		}
		if err := unix.Unlinkat(fd, name, 0); err != nil && !errors.Is(err, os.ErrNotExist) {
			if d.log != nil {
				d.log.Warn("remove stale rule set", "file", name, "err", err)
			}
			ok = false
		}
	}
	return ok
}
