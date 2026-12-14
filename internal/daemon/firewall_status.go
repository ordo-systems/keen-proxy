package daemon

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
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
	cfg := d.cfg
	if d.rollbackPending != nil {
		cfg = d.rollbackPending
	}
	if cfg == nil {
		cfg = d.opt.InitialConfig
	}
	if cfg == nil {
		return st
	}
	st.Backend = cfg.Firewall.EffectiveBackend()
	if d.firewallRun.generation != 0 {
		generation := d.revisionEpoch + ":fw:" + strconv.FormatUint(d.firewallRun.generation, 36)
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

	ready := d.firewallPlanReadyLocked()
	if st.Backend == model.FirewallBackendNFTables {
		plan := d.plan
		if !isNativeNFT(plan) || plan.Mode == "" {
			present, err := d.opt.Firewall.NFTTablePresent(ctx)
			if err != nil {
				return st
			}
			st.TablePresent = &present
			ready = false
		} else {
			present, hooks, err := d.opt.Firewall.NFTStatus(ctx, plan)
			if err == nil || present {
				st.TablePresent = &present
			}
			if err != nil {
				return st
			}
			ready = ready && present && len(hooks) != 0
			for name, active := range hooks {
				switch name {
				case "dns", "tcp_redirect", "udp_tproxy", "quic_guard", "dns_guard_input", "dns_guard_forward":
					st.Hooks[name] = active
					ready = ready && active
				default:
					ready = false
				}
			}
		}
	} else if ready {
		ready = d.opt.Firewall.Healthy(ctx, d.plan)
	}
	switch {
	case ctx.Err() != nil || (st.TProxyMark != nil && st.TProxyRoute == nil && ready):
		st.State = "unknown"
	case ready && st.ProcessRunning && (st.TProxyRoute == nil || *st.TProxyRoute):
		st.State = "active"
	case d.planOn || d.planPending || d.planDetachPending || (st.TablePresent != nil && *st.TablePresent):
		st.State = "incomplete"
	case d.startupBlocked != nil || d.closed:
		st.State = "inactive"
	}
	return st
}

func (d *Daemon) firewallPlanReadyLocked() bool {
	return d.planOn && !d.planPending && !d.planDetachPending && !d.dependenciesPending &&
		d.rollbackPending == nil && d.startupBlocked == nil &&
		(!isNativeNFT(d.plan) || len(d.plan.Interfaces) != 0)
}

func (d *Daemon) tproxyRouteStatusLocked(cfg *model.Config) *bool {
	route := netfilter.TProxyRoute{Mark: cfg.Intercept.FWMark, Table: cfg.Intercept.RouteTable}
	ready, err := d.checkTProxyRoute(route)
	if err != nil {
		return nil
	}
	return &ready
}

func (d *Daemon) nativeRouteHealthyLocked() bool {
	if !isNativeNFT(d.plan) || d.plan.Mode != model.InterceptTProxy {
		return true
	}
	if d.cfg == nil {
		return false
	}
	ready := d.tproxyRouteStatusLocked(d.cfg)
	return ready != nil && *ready
}
