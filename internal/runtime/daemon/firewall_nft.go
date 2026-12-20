package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
)

var errNFTPreflight = errors.New("native nftables preflight")
var errIPTablesPreflight = errors.New("iptables migration preflight")

func isNativeNFT(plan netfilter.Plan) bool {
	return plan.Backend == model.FirewallBackendNFTables
}

func (d *Daemon) usesNativeFirewallLocked() bool {
	prev := d.cfg
	if pending := d.apply.rollbackPendingLocked(); pending != nil {
		prev = pending
	}
	return isNativeNFT(d.plan) || (prev != nil && prev.Firewall.EffectiveBackend() == model.FirewallBackendNFTables)
}

func (d *Daemon) switchingToIPTablesLocked(cfg *model.Config) bool {
	return cfg.Firewall.EffectiveBackend() == model.FirewallBackendIPTables && d.usesNativeFirewallLocked()
}

// Keep scope lifecycle on the legacy backend. Requiring a separate Apply
// prevents a failed switch from needing to clean up scope during native rollback.
func (d *Daemon) checkScopeBackendTransitionLocked(next *model.Config) error {
	if next.Firewall.EffectiveBackend() == model.FirewallBackendNFTables &&
		(d.scopeMayExist || d.installedScope.OpenWrtScope != nil) {
		return errors.New("disable openwrt_scope before switching to nftables")
	}
	if next.OpenWrtScope != nil && d.usesNativeFirewallLocked() {
		return errors.New("apply the iptables backend before enabling openwrt_scope")
	}
	return nil
}

func (d *Daemon) preflightNFTLocked(ctx context.Context, plan netfilter.Plan) error {
	ctx, cancel := context.WithTimeout(ctx, firewallNativeTimeout)
	defer cancel()
	if err := d.opt.Firewall.PreflightNFT(ctx, plan); err != nil {
		return atConfigStage(fmt.Errorf("%w: %w", errNFTPreflight, err), errNFTPreflight.Error())
	}
	return nil
}

func (d *Daemon) preflightIPTablesMigrationLocked(ctx context.Context, plan netfilter.Plan) error {
	ctx, cancel := context.WithTimeout(ctx, firewallNativeTimeout)
	defer cancel()
	if err := d.opt.Firewall.PreflightIPTables(ctx, plan); err != nil {
		return atConfigStage(fmt.Errorf("%w: %w", errIPTablesPreflight, err), errIPTablesPreflight.Error())
	}
	return nil
}

// removeResidualNFTLocked cleans up a previous daemon after an unclean stop,
// without treating a missing nft executable or foreign table as owned state.
func (d *Daemon) removeResidualNFTLocked(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, firewallStartupDetachTimeout)
	defer cancel()
	present, err := d.opt.Firewall.NFTTablePresent(ctx)
	if errors.Is(err, exec.ErrNotFound) || errors.Is(err, netfilter.ErrNFTForeignTable) {
		return nil
	}
	if err == nil && present {
		err = d.opt.Firewall.Detach(ctx, netfilter.Plan{Backend: model.FirewallBackendNFTables})
	}
	return atConfigStage(err, "detach residual native interception rules")
}

// detachResidualLegacyLocked removes jumps visible to iptables, when available,
// and checks nft compatibility tables in case iptables uses a separate ruleset.
func (d *Daemon) detachResidualLegacyLocked(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, firewallStartupDetachTimeout)
	defer cancel()
	if _, err := exec.LookPath(d.opt.Firewall.IPTables); err == nil {
		if err := d.opt.Firewall.Detach(ctx, netfilter.Plan{Mode: model.InterceptTProxy}); err != nil {
			return err
		}
	} else if !errors.Is(err, exec.ErrNotFound) && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return d.opt.Firewall.CheckNFTLegacyJumps(ctx)
}

func (d *Daemon) ensureTProxyRouteLocked() error {
	if (!isNativeNFT(d.plan) && !d.routeReleasePending) || d.plan.Mode != model.InterceptTProxy {
		return nil
	}
	if d.cfg == nil {
		return errors.New("no configuration for the TPROXY route")
	}
	route := netfilter.TProxyRoute{Mark: d.plan.FWMark, Table: d.cfg.Intercept.RouteTable}
	ready, err := d.checkTProxyRoute(route)
	if err != nil || ready {
		if ready {
			// The prior plan can reuse its existing, still functional lease.
			d.routeReleasePending = false
		}
		return err
	}
	if d.routeRelease != nil {
		// Only release objects we own before acquiring a new lease. This avoids
		// stacking releases during repeated fw4 or administrator changes.
		if err := d.removeRouteLocked(); err != nil {
			return err
		}
	}
	release, err := d.acquireTProxyRoute(route)
	if err == nil {
		d.route, d.routeRelease = route, release
	}
	return err
}
