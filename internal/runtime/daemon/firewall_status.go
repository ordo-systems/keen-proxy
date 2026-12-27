package daemon

import (
	"cmp"
	"context"
	"fmt"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

// FirewallStatus exposes firewall evidence independently of process liveness.
// Unknown or inapplicable observations are null; errors are bounded identifiers,
// never command output or configuration material.
type FirewallStatus struct {
	Backend        string          `json:"backend"`
	State          string          `json:"state"`
	ProcessRunning bool            `json:"process_running"`
	Generation     *string         `json:"generation"`
	TablePresent   *bool           `json:"table_present"`
	Hooks          map[string]bool `json:"hooks"`
	TProxyMark     *string         `json:"tproxy_mark"`
	TProxyRoute    *bool           `json:"tproxy_route"`
	LastReconcile  *time.Time      `json:"last_reconcile"`
	LastError      *string         `json:"last_error"`
}

type firewallReconciliation struct {
	generation uint64
	at         time.Time
	lastError  string
}

func (r *firewallReconciliation) succeeded(installed bool) {
	if installed {
		r.generation++
	}
	r.at = time.Now().UTC()
	r.lastError = ""
}

func (r *firewallReconciliation) failed(code string) {
	r.at = time.Now().UTC()
	r.lastError = code
}

// FirewallStatus inspects the active plan without writing firewall or routing state.
func (d *Daemon) FirewallStatus(ctx context.Context) FirewallStatus {
	d.mu.Lock()
	defer d.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	st := FirewallStatus{
		Backend: model.FirewallBackendIPTables, State: "unknown", Hooks: map[string]bool{},
		ProcessRunning: d.runCtx != nil && d.runCtx.Err() == nil && !d.closed,
	}
	cfg := cmp.Or(d.apply.rollbackPendingLocked(), d.cfg, d.opt.InitialConfig)
	if cfg == nil {
		return st
	}
	d.snapshotFirewallStatusLocked(cfg, &st)

	ready := d.firewallPlanReadyLocked()
	if st.Backend == model.FirewallBackendNFTables {
		live, err := d.inspectNativeFirewallStatusLocked(ctx, &st)
		if err != nil {
			return st
		}
		ready = ready && live
	} else if ready {
		ready = d.opt.Firewall.Healthy(ctx, d.plan)
	}
	if ctx.Err() == nil {
		st.State = d.firewallStatusStateLocked(st, ready)
	}
	return st
}

// snapshotFirewallStatusLocked copies reconciliation evidence and observes the
// selected configuration's policy route before probing the plan's rules.
func (d *Daemon) snapshotFirewallStatusLocked(cfg *model.Config, st *FirewallStatus) {
	st.Backend = cfg.Firewall.EffectiveBackend()
	if d.firewallRun.generation != 0 {
		generation := d.apply.firewallGenerationToken(d.firewallRun.generation)
		st.Generation = &generation
	}
	if !d.firewallRun.at.IsZero() {
		at := d.firewallRun.at
		st.LastReconcile = &at
	}
	if d.firewallRun.lastError != "" {
		lastError := d.firewallRun.lastError
		st.LastError = &lastError
	}
	if cfg.Intercept.Mode == model.InterceptTProxy {
		mark := fmt.Sprintf("0x%x", cfg.Intercept.FWMark)
		st.TProxyMark = &mark
		st.TProxyRoute = d.tproxyRouteStatusLocked(cfg)
	}
}

// inspectNativeFirewallStatusLocked distinguishes a merely present table from
// verified hooks, retaining confirmed presence if the hook inspection fails.
func (d *Daemon) inspectNativeFirewallStatusLocked(ctx context.Context, st *FirewallStatus) (bool, error) {
	plan := d.plan
	if !isNativeNFT(plan) || plan.Mode == "" {
		present, err := d.opt.Firewall.NFTTablePresent(ctx)
		if err != nil {
			return false, err
		}
		st.TablePresent = &present
		return false, nil
	}
	present, hooks, err := d.opt.Firewall.NFTStatus(ctx, plan)
	if err == nil || present {
		st.TablePresent = &present
	}
	if err != nil {
		return false, err
	}
	active := recordFirewallStatusHooks(st.Hooks, hooks)
	return present && active, nil
}

// recordFirewallStatusHooks publishes only supported hook names; empty or
// unrecognized hook evidence cannot establish readiness.
func recordFirewallStatusHooks(dst, hooks map[string]bool) bool {
	ready := len(hooks) != 0
	for name, active := range hooks {
		switch name {
		case "dns", "tcp_redirect", "udp_tproxy", "quic_guard", "dns_guard_input", "dns_guard_forward":
			dst[name] = active
			ready = ready && active
		default:
			ready = false
		}
	}
	return ready
}

// firewallStatusStateLocked requires route evidence only when the TPROXY
// rules are otherwise ready and have ingress. Missing rules already establish
// incompleteness.
func (d *Daemon) firewallStatusStateLocked(st FirewallStatus, ready bool) string {
	if ready && st.TProxyMark != nil && len(d.plan.Interfaces) != 0 {
		if st.TProxyRoute == nil {
			return "unknown"
		}
		ready = *st.TProxyRoute
	}
	return d.firewallLifecycleStateLocked(ready && st.ProcessRunning, st.TablePresent)
}

// firewallLifecycleStateLocked reports remaining or pending interception
// evidence even after the process stops.
func (d *Daemon) firewallLifecycleStateLocked(active bool, tablePresent *bool) string {
	switch {
	case active:
		return "active"
	case d.planOn || d.planPending || d.planDetachPending || (tablePresent != nil && *tablePresent):
		return "incomplete"
	case d.apply.isStartupBlockedLocked() || d.closed:
		return "inactive"
	default:
		return "unknown"
	}
}

func (d *Daemon) firewallPlanReadyLocked() bool {
	return d.planOn && !d.planPending && !d.planDetachPending && !d.dependenciesPending &&
		d.apply.rollbackPendingLocked() == nil && !d.apply.isStartupBlockedLocked() &&
		(!isNativeNFT(d.plan) || len(d.plan.Interfaces) != 0)
}

// tproxyRouteStatusLocked returns nil if the route state is unknown or if the
// current plan has no eligible ingress and therefore needs no policy route.
func (d *Daemon) tproxyRouteStatusLocked(cfg *model.Config) *bool {
	ingress := d.plan.Interfaces
	if d.plan.Mode == "" {
		ingress = cfg.LAN.IngressInterfaces() // No plan has resolved eligibility yet.
	}
	if len(ingress) == 0 {
		return nil
	}
	ready, err := d.checkTProxyRoute(tproxyRouteFor(cfg, ingress))
	if err != nil {
		return nil
	}
	return &ready
}

func (d *Daemon) nativeRouteHealthyLocked() bool {
	if !isNativeNFT(d.plan) || d.plan.Mode != model.InterceptTProxy {
		return true
	}
	if len(d.plan.Interfaces) == 0 {
		return d.routeRelease == nil
	}
	if d.cfg == nil {
		return false
	}
	ready := d.tproxyRouteStatusLocked(d.cfg)
	return ready != nil && *ready
}

// tproxyRouteCleanupHealthyLocked reports whether any failed post-commit TPROXY
// route prune or release still needs a watchdog retry.
func (d *Daemon) tproxyRouteCleanupHealthyLocked() bool {
	if d.plan.Mode != model.InterceptTProxy {
		return true
	}
	if d.routeReleasePending {
		return false
	}
	if len(d.plan.Interfaces) == 0 {
		return d.routeRelease == nil
	}
	if d.routeRelease != nil && d.cfg != nil && !d.route.Equal(d.plannedTProxyRouteLocked()) {
		return false
	}
	return true
}
