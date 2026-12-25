//go:build linux

package netfilter

import (
	"errors"
	"fmt"
	"net"
	"slices"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// RulePriority places our rule before main (32766) but after Keenetic system
// rules (priorities 0 and 1158 on Netcraze Titan SE).
const RulePriority = 10100

// scopedRules builds one policy rule per ingress interface. It never falls
// back to an unscoped rule, which would capture router-originated traffic.
func (r TProxyRoute) scopedRules() ([]*netlink.Rule, error) {
	names := r.ingressInterfaces()
	if len(names) == 0 {
		return nil, errors.New("TPROXY policy route requires at least one ingress interface")
	}
	// The kernel routes locally generated packets as if they arrived on lo.
	if slices.Contains(names, "lo") {
		return nil, errors.New("TPROXY policy route cannot use loopback interface \"lo\"")
	}
	rules := make([]*netlink.Rule, len(names))
	for i, name := range names {
		rules[i] = r.legacyUnscopedRule()
		rules[i].IifName = name
	}
	return rules, nil
}

// legacyUnscopedRule is the single rule installed through v1.2.2. It is only
// used to recognize and remove a copy left behind by an unclean stop.
func (r TProxyRoute) legacyUnscopedRule() *netlink.Rule {
	rule := netlink.NewRule()
	rule.Family = unix.AF_INET
	rule.Type = unix.FR_ACT_TO_TBL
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

// Apply installs the policy rules and local route idempotently, replacing a
// legacy unscoped rule.
func (r TProxyRoute) Apply() error {
	rt, err := r.route()
	if err != nil {
		return err
	}
	return r.apply(&kernelRouteOps{}, rt)
}

func (r TProxyRoute) apply(ops routeOps, rt *netlink.Route) error {
	rules, err := r.scopedRules()
	if err != nil {
		return err
	}
	// A refused migration must leave the routing table untouched.
	if err := r.removeLegacyRules(ops); err != nil {
		return err
	}
	if err := ops.RouteReplace(rt); err != nil {
		return fmt.Errorf("local default route in table %d: %w", r.Table, err)
	}
	for _, rule := range rules {
		if err := ops.RuleAdd(rule); err != nil && !errors.Is(err, unix.EEXIST) {
			return fmt.Errorf("%s: %w", describeRule(rule), err)
		}
	}
	return nil
}

// removeLegacyRules deletes every legacy unscoped copy, or none if a delete
// request could remove another rule instead.
func (r TProxyRoute) removeLegacyRules(ops routeOps) error {
	legacy := r.legacyUnscopedRule()
	view := routeInspection{ops: ops}
	count, err := view.removableUnscopedRules(legacy)
	if err != nil {
		return fmt.Errorf("inspect legacy %s: %w", describeRule(legacy), err)
	}
	return deleteLegacyRules(ops, legacy, count)
}

// RetireLegacyUnscoped removes the rule left by an older release when there is
// no ingress to acquire scoped rules for. It ignores Interfaces, leaves routes
// and scoped rules alone, and refuses if a deletion would be ambiguous.
func (r TProxyRoute) RetireLegacyUnscoped() error {
	return r.removeLegacyRules(&kernelRouteOps{})
}

func deleteLegacyRules(ops routeOps, legacy *netlink.Rule, count int) error {
	for range count {
		if err := ops.RuleDel(legacy); err != nil && !alreadyAbsent(err) {
			return fmt.Errorf("remove legacy %s: %w", describeRule(legacy), err)
		}
	}
	return nil
}

func describeRule(rule *netlink.Rule) string {
	if rule.IifName == "" {
		return fmt.Sprintf("ip rule fwmark 0x%x", rule.Mark)
	}
	return fmt.Sprintf("ip rule fwmark 0x%x iif %s", rule.Mark, rule.IifName)
}

// alreadyAbsent recognizes deletion of a missing object: the kernel reports
// ESRCH for routes and ENOENT for policy rules.
func alreadyAbsent(err error) bool {
	return errors.Is(err, unix.ESRCH) || errors.Is(err, unix.ENOENT)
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
	rules, err := r.scopedRules()
	if err != nil {
		return false, err
	}
	view := routeInspection{ops: ops}
	for _, rule := range rules {
		if found, err := view.existingPolicyRule(rule); err != nil || !found {
			return false, err
		}
	}
	found, _, err := view.localDefault(rt)
	return found, err
}

// Preflight checks for conflicts without requiring either policy object to exist.
// A retiring lease projects only objects that its release would remove. A
// legacy unscoped rule is accepted if acquisition could safely replace it.
func (r TProxyRoute) Preflight(retiring *TProxyRouteLease) error {
	rt, err := r.route()
	if err != nil {
		return err
	}
	return r.preflight(&kernelRouteOps{}, rt, retiring)
}

func (r TProxyRoute) preflight(ops routeOps, rt *netlink.Route, retiring *TProxyRouteLease) error {
	rules, err := r.scopedRules()
	if err != nil {
		return err
	}
	view := routeInspection{ops: ops, allowLegacyUnscoped: true}
	if retiring != nil {
		view.retireRules, view.retireRoute = retiring.rules, retiring.route
	}
	if _, _, err := r.inspectRules(&view, rules); err != nil {
		return err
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

// PreflightLegacyRetirement checks whether RetireLegacyUnscoped could remove an
// older release's rule once the retiring lease, if any, has been released. It
// ignores Interfaces and does not inspect routes.
func (r TProxyRoute) PreflightLegacyRetirement(retiring *TProxyRouteLease) error {
	return r.preflightLegacyRetirement(&kernelRouteOps{}, retiring)
}

func (r TProxyRoute) preflightLegacyRetirement(ops routeOps, retiring *TProxyRouteLease) error {
	view := routeInspection{ops: ops}
	if retiring != nil {
		view.retireRules = retiring.rules
	}
	if _, err := view.removableUnscopedRules(r.legacyUnscopedRule()); err != nil {
		return fmt.Errorf("ip rule fwmark 0x%x: %w", r.Mark, err)
	}
	return nil
}

// inspectRules returns the wanted rules missing from the kernel and the number
// of legacy unscoped copies that must be removed before adding them.
func (r TProxyRoute) inspectRules(view *routeInspection, rules []*netlink.Rule) (missing []*netlink.Rule, legacy int, err error) {
	for _, rule := range rules {
		found, err := view.existingPolicyRule(rule)
		if err != nil {
			return nil, 0, fmt.Errorf("%s: %w", describeRule(rule), err)
		}
		if !found {
			missing = append(missing, rule)
		}
	}
	unscoped := r.legacyUnscopedRule()
	legacy, err = view.removableUnscopedRules(unscoped)
	if err != nil {
		return nil, 0, fmt.Errorf("inspect legacy %s: %w", describeRule(unscoped), err)
	}
	return missing, legacy, nil
}

// TProxyRouteLease tracks only the route and rules created by its acquisition.
// Compatible borrowed objects are omitted and never released.
type TProxyRouteLease struct {
	ops   routeOps
	mark  uint32 // with table, identifies the policy even if every object is borrowed
	table int
	rules []*netlink.Rule
	route *netlink.Route
}

// Release removes only acquired objects, retaining cleanup on failure.
func (l *TProxyRouteLease) Release() error {
	err := l.deleteRules(func(*netlink.Rule) bool { return true })
	if l.route != nil {
		if routeErr := l.ops.RouteDel(l.route); routeErr != nil && !alreadyAbsent(routeErr) {
			err = errors.Join(err, fmt.Errorf("remove local default route in table %d: %w", l.route.Table, routeErr))
		} else {
			l.route = nil
		}
	}
	return err
}

// Reconcile changes the leased ingress to target.Interfaces without touching
// rules that stay wanted or the shared local route. The mark and table must not
// change. After an error the lease still tracks everything it owns, possibly
// including rules outside both ingress sets, so the caller must reconcile again
// or release it.
func (l *TProxyRouteLease) Reconcile(target TProxyRoute) error {
	rt, err := target.route()
	if err != nil {
		return err
	}
	return l.reconcile(target, rt)
}

func (l *TProxyRouteLease) reconcile(target TProxyRoute, rt *netlink.Route) error {
	rules, err := target.scopedRules()
	if err != nil {
		return err
	}
	if target.Mark != l.mark || target.Table != l.table {
		return errors.New("cannot change the mark or table of an acquired TPROXY policy route")
	}
	view := routeInspection{ops: l.ops, allowLegacyUnscoped: true}
	missing, legacy, err := target.inspectRules(&view, rules)
	if err != nil {
		return err
	}
	if err := l.restoreRoute(&view, rt); err != nil {
		return err
	}
	if err := deleteLegacyRules(l.ops, target.legacyUnscopedRule(), legacy); err != nil {
		return err
	}
	// Add before deleting, so a failed addition leaves the old ingress working.
	if err := l.addRules(missing); err != nil {
		return err
	}
	obsolete := func(rule *netlink.Rule) bool { return !containsIngress(rules, rule.IifName) }
	return l.deleteRules(obsolete)
}

// restoreRoute recreates the local default route if it was removed externally.
func (l *TProxyRouteLease) restoreRoute(view *routeInspection, rt *netlink.Route) error {
	found, _, err := view.localDefault(rt)
	if err != nil {
		return fmt.Errorf("inspect local default route in table %d: %w", rt.Table, err)
	}
	if found {
		return nil
	}
	created, err := addLocalDefault(view, rt)
	if created {
		l.route = rt
	}
	return err
}

// addRules installs missing rules. On failure it removes the ones it created,
// except those the lease already owned and had lost to an external change.
func (l *TProxyRouteLease) addRules(missing []*netlink.Rule) error {
	var added []*netlink.Rule
	for _, rule := range missing {
		if err := l.ops.RuleAdd(rule); err != nil {
			isAdded := func(rule *netlink.Rule) bool { return slices.Contains(added, rule) }
			return errors.Join(fmt.Errorf("%s: %w", describeRule(rule), err), l.deleteRules(isAdded))
		}
		if !containsIngress(l.rules, rule.IifName) {
			added = append(added, rule)
			l.rules = append(l.rules, rule)
		}
	}
	return nil
}

// deleteRules removes the selected owned rules, retaining failed deletions.
func (l *TProxyRouteLease) deleteRules(selected func(*netlink.Rule) bool) error {
	var errs []error
	var retained []*netlink.Rule
	for _, rule := range l.rules {
		if selected(rule) {
			err := l.ops.RuleDel(rule)
			if err == nil || alreadyAbsent(err) {
				continue
			}
			errs = append(errs, fmt.Errorf("remove %s: %w", describeRule(rule), err))
		}
		retained = append(retained, rule)
	}
	l.rules = retained
	return errors.Join(errs...)
}

func containsIngress(rules []*netlink.Rule, name string) bool {
	return slices.ContainsFunc(rules, func(rule *netlink.Rule) bool { return rule.IifName == name })
}

// rollBack undoes a failed acquisition. It returns the lease only if some
// objects could not be removed, so that the caller can retry their release.
func (l *TProxyRouteLease) rollBack(cause error) (*TProxyRouteLease, error) {
	if err := l.Release(); err != nil {
		return l, errors.Join(cause, err)
	}
	return nil, cause
}

// Acquire creates the policy objects without replacing existing routes. Its
// release function removes only objects created by this acquisition. If it is
// returned with an error, some objects remain and still need to be released.
func (r TProxyRoute) Acquire() (func() error, error) {
	lease, err := r.AcquireLease()
	if lease == nil {
		return nil, err
	}
	return lease.Release, err
}

// AcquireLease retains the ownership information needed to preflight
// replacements. A lease returned with an error owns only the objects that a
// failed rollback left behind; the caller must keep retrying its release.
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
	RouteReplace(*netlink.Route) error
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
	rules, err := r.scopedRules()
	if err != nil {
		return nil, err
	}
	view := routeInspection{ops: ops, allowLegacyUnscoped: true}
	missing, legacy, err := r.inspectRules(&view, rules)
	if err != nil {
		return nil, err
	}
	created, err := addLocalDefault(&view, rt)
	if err != nil {
		return nil, err
	}
	lease := &TProxyRouteLease{ops: ops, mark: r.Mark, table: r.Table}
	if created {
		lease.route = rt
	}
	// Remove the legacy rule before adding scoped rules: a delete request
	// without an interface could otherwise match one of them.
	if err := deleteLegacyRules(ops, r.legacyUnscopedRule(), legacy); err != nil {
		return lease.rollBack(err)
	}
	for _, rule := range missing {
		if err := ops.RuleAdd(rule); err != nil {
			return lease.rollBack(fmt.Errorf("%s: %w", describeRule(rule), err))
		}
		lease.rules = append(lease.rules, rule)
	}
	return lease, nil
}

// addLocalDefault creates the route or accepts a compatible existing one, and
// reports whether it was created.
func addLocalDefault(view *routeInspection, rt *netlink.Route) (created bool, err error) {
	routeErr := view.ops.RouteAdd(rt)
	if routeErr == nil {
		return true, nil
	}
	if errors.Is(routeErr, unix.EEXIST) {
		found, _, err := view.localDefault(rt)
		if err != nil {
			return false, fmt.Errorf("inspect local default route in table %d: %w", rt.Table, err)
		}
		if found {
			return false, nil
		}
	}
	return false, fmt.Errorf("local default route in table %d: %w", rt.Table, routeErr)
}

// Remove deletes every copy of the scoped and legacy policy rules and removes
// the local route.
func (r TProxyRoute) Remove() error {
	rt, err := r.route()
	if err != nil {
		return err
	}
	return r.remove(&kernelRouteOps{}, rt)
}

func (r TProxyRoute) remove(ops routeOps, rt *netlink.Route) error {
	rules, err := r.scopedRules()
	if err != nil {
		return err
	}
	var errs []error
	for _, rule := range rules {
		var err error
		for err == nil {
			err = ops.RuleDel(rule)
		}
		if !alreadyAbsent(err) {
			errs = append(errs, fmt.Errorf("remove %s: %w", describeRule(rule), err))
		}
	}
	errs = append(errs, r.removeLegacyRules(ops))
	if err := ops.RouteDel(rt); err != nil && !alreadyAbsent(err) {
		errs = append(errs, fmt.Errorf("remove local default route in table %d: %w", r.Table, err))
	}
	return errors.Join(errs...)
}
