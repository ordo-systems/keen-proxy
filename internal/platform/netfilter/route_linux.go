//go:build linux

package netfilter

import (
	"errors"
	"fmt"
	"net"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// RulePriority places our rule before main (32766) but after Keenetic system
// rules (priorities 0 and 1158 on Netcraze Titan SE).
const RulePriority = 10100

// TProxyRoute installs a fwmark policy rule and a local default route via lo.
// These deliver marked TPROXY packets to the sing-box socket.
type TProxyRoute struct {
	Mark  uint32
	Table int
}

func (r TProxyRoute) rule() *netlink.Rule {
	rule := netlink.NewRule()
	rule.Family = unix.AF_INET
	rule.Mark = r.Mark
	mask := r.Mark
	rule.Mask = &mask
	rule.Table = r.Table
	rule.Priority = RulePriority
	return rule
}

func (r TProxyRoute) route() (*netlink.Route, error) {
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		return nil, fmt.Errorf("lo interface: %w", err)
	}
	_, def, _ := net.ParseCIDR("0.0.0.0/0")
	return &netlink.Route{
		LinkIndex: lo.Attrs().Index, Dst: def, Table: r.Table,
		Type: unix.RTN_LOCAL, Scope: netlink.SCOPE_HOST,
	}, nil
}

// Apply installs the policy rule and local route idempotently.
func (r TProxyRoute) Apply() error {
	rt, err := r.route()
	if err != nil {
		return err
	}
	if err := netlink.RouteReplace(rt); err != nil {
		return fmt.Errorf("local default route in table %d: %w", r.Table, err)
	}
	if err := netlink.RuleAdd(r.rule()); err != nil && !errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("ip rule fwmark 0x%x: %w", r.Mark, err)
	}
	return nil
}

// Ready inspects both halves of the policy route without acquiring either.
func (r TProxyRoute) Ready() (bool, error) {
	rt, err := r.route()
	if err != nil {
		return false, err
	}
	return r.ready(&kernelRouteOps{}, rt)
}

func (r TProxyRoute) ready(ops routeOps, rt *netlink.Route) (bool, error) {
	rule := r.rule()
	rule.Type = unix.FR_ACT_TO_TBL
	view := routeInspection{ops: ops}
	if found, err := view.existingPolicyRule(rule); err != nil || !found {
		return false, err
	}
	found, _, err := view.localDefault(rt)
	return found, err
}

// Preflight checks for conflicts without requiring either policy object to exist.
// A retiring lease projects only objects that its release would remove.
func (r TProxyRoute) Preflight(retiring *TProxyRouteLease) error {
	rt, err := r.route()
	if err != nil {
		return err
	}
	return r.preflight(&kernelRouteOps{}, rt, retiring)
}

func (r TProxyRoute) preflight(ops routeOps, rt *netlink.Route, retiring *TProxyRouteLease) error {
	view := routeInspection{ops: ops}
	if retiring != nil {
		view.retireRule, view.retireRoute = retiring.rule, retiring.route
	}
	rule := r.rule()
	rule.Type = unix.FR_ACT_TO_TBL
	if _, err := view.existingPolicyRule(rule); err != nil {
		return fmt.Errorf("ip rule fwmark 0x%x: %w", r.Mark, err)
	}
	found, occupied, err := view.localDefault(rt)
	if err != nil {
		return fmt.Errorf("inspect local default route in table %d: %w", r.Table, err)
	}
	if occupied && !found {
		return fmt.Errorf("conflicting default route in table %d: %w", r.Table, unix.EEXIST)
	}
	return nil
}

// TProxyRouteLease tracks only the route and rule created by its acquisition.
// Compatible borrowed objects are omitted and never released.
type TProxyRouteLease struct {
	ops   routeOps
	rule  *netlink.Rule
	route *netlink.Route
}

// Release removes only acquired objects, retaining cleanup on failure.
func (l *TProxyRouteLease) Release() error {
	var ruleErr, routeErr error
	if l.rule != nil {
		if err := l.ops.RuleDel(l.rule); err != nil && !errors.Is(err, unix.ESRCH) {
			ruleErr = fmt.Errorf("remove ip rule fwmark 0x%x: %w", l.rule.Mark, err)
		} else {
			l.rule = nil
		}
	}
	if l.route != nil {
		if err := l.ops.RouteDel(l.route); err != nil && !errors.Is(err, unix.ESRCH) {
			routeErr = fmt.Errorf("remove local default route in table %d: %w", l.route.Table, err)
		} else {
			l.route = nil
		}
	}
	return errors.Join(ruleErr, routeErr)
}

// Acquire creates the policy objects without replacing existing routes. Its
// release function removes only objects created by this acquisition.
func (r TProxyRoute) Acquire() (func() error, error) {
	lease, err := r.AcquireLease()
	if err != nil {
		return nil, err
	}
	return lease.Release, nil
}

// AcquireLease retains the ownership information needed to preflight replacements.
func (r TProxyRoute) AcquireLease() (*TProxyRouteLease, error) {
	rt, err := r.route()
	if err != nil {
		return nil, err
	}
	return r.acquire(&kernelRouteOps{}, rt)
}

type routeOps interface {
	RuleAdd(*netlink.Rule) error
	RuleDel(*netlink.Rule) error
	dumpIPv4Rules(func([]byte) bool) error
	RouteAdd(*netlink.Route) error
	RouteDel(*netlink.Route) error
	RouteListFiltered(int, *netlink.Route, uint64) ([]netlink.Route, error)
	LinkByIndex(int) (netlink.Link, error)
}

type kernelRouteOps struct{ netlink.Handle }

// RuleListFiltered in netlink v1.3.1 omits the action. Read it and the rule's
// selectors from the same dump rather than trying to join two snapshots.
func (*kernelRouteOps) dumpIPv4Rules(visit func([]byte) bool) error {
	req := nl.NewNetlinkRequest(unix.RTM_GETRULE, unix.NLM_F_DUMP)
	req.AddData(&nl.RtMsg{RtMsg: unix.RtMsg{Family: unix.AF_INET}})
	return req.ExecuteIter(unix.NETLINK_ROUTE, unix.RTM_NEWRULE, visit)
}

func (r TProxyRoute) acquire(ops routeOps, rt *netlink.Route) (*TProxyRouteLease, error) {
	rule := r.rule()
	rule.Type = unix.FR_ACT_TO_TBL
	view := routeInspection{ops: ops}
	borrowRule, err := view.existingPolicyRule(rule)
	if err != nil {
		return nil, fmt.Errorf("ip rule fwmark 0x%x: %w", r.Mark, err)
	}
	routeErr := ops.RouteAdd(rt)
	if errors.Is(routeErr, unix.EEXIST) {
		found, _, err := view.localDefault(rt)
		if err != nil {
			return nil, fmt.Errorf("inspect local default route in table %d: %w", r.Table, err)
		}
		if !found {
			return nil, fmt.Errorf("local default route in table %d: %w", r.Table, routeErr)
		}
	} else if routeErr != nil {
		return nil, fmt.Errorf("local default route in table %d: %w", r.Table, routeErr)
	}
	lease := &TProxyRouteLease{ops: ops}
	if routeErr == nil {
		lease.route = rt
	}
	if borrowRule {
		return lease, nil
	}
	if err := ops.RuleAdd(rule); err != nil {
		return nil, errors.Join(fmt.Errorf("ip rule fwmark 0x%x: %w", r.Mark, err), lease.Release())
	}
	lease.rule = rule
	return lease, nil
}

// Remove deletes every copy of the policy rule and removes the local route.
func (r TProxyRoute) Remove() error {
	for {
		if err := netlink.RuleDel(r.rule()); err != nil {
			break
		}
	}
	rt, err := r.route()
	if err != nil {
		return err
	}
	if err := netlink.RouteDel(rt); err != nil && !errors.Is(err, unix.ESRCH) {
		return err
	}
	return nil
}
