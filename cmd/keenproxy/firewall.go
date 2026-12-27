package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
)

// inspectNFT is used by service tooling before stopping the previous instance
// and after starting the candidate; neither mode installs any state.
func inspectNFT(ctx context.Context, configPath, arpPath, ruleSetDir string, verify bool, readTopology func(*model.Config) (topology.Topology, error)) error {
	cfg, err := configstore.Load(configPath)
	if err != nil {
		return errors.New("load configuration: " + configstore.DiagnosticReason(err))
	}
	if cfg.Firewall.EffectiveBackend() != model.FirewallBackendNFTables {
		return errors.New("operation requires firewall.backend: nftables")
	}
	if verify {
		// The installed application rules use the daemon's neighbor snapshot.
		// An empty snapshot still compiles the exact expected DNS rules.
		arpPath = ""
	}
	out, err := compileDryRun(cfg, configPath, arpPath, ruleSetDir, "", func(_ error, reason string) (compile.Output, error) {
		return compile.Output{}, errors.New(reason)
	}, readTopology)
	if err != nil {
		return err
	}
	fw := netfilter.NewFirewall()
	route := netfilter.TProxyRoute{
		Mark: cfg.Intercept.FWMark, Table: cfg.Intercept.RouteTable, Interfaces: out.Plan.Interfaces,
	}
	if !verify {
		if err := fw.PreflightNFT(ctx, out.Plan); err != nil {
			return err
		}
		if cfg.Intercept.Mode != model.InterceptTProxy {
			return nil
		}
		// Without eligible ingress the daemon installs no policy route and only
		// retires the rule of an older release.
		preflight := route.Preflight
		if len(route.Interfaces) == 0 {
			preflight = route.PreflightLegacyRetirement
		}
		if err := preflight(nil); err != nil {
			return fmt.Errorf("preflight TPROXY policy routing: %w", err)
		}
		return nil
	}
	if len(out.Plan.Interfaces) == 0 {
		return errors.New("native nftables firewall has no eligible LAN ingress")
	}
	present, hooks, err := fw.NFTHookStatus(ctx, out.Plan)
	if err != nil {
		return fmt.Errorf("inspect native nftables firewall: %w", err)
	}
	if !present || len(hooks) == 0 {
		return errors.New("native nftables firewall is not installed")
	}
	for name, active := range hooks {
		if !active {
			return fmt.Errorf("native nftables hook %s is not active", name)
		}
	}
	if cfg.Intercept.Mode == model.InterceptTProxy {
		ready, err := route.Ready()
		if err != nil {
			return fmt.Errorf("inspect TPROXY policy routing: %w", err)
		}
		if !ready {
			return errors.New("TPROXY policy route is not available")
		}
	}
	return nil
}
