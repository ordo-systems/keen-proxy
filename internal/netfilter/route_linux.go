//go:build linux

package netfilter

import (
	"encoding/binary"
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

// routeInspection models the kernel state after releasing a known lease,
// without changing the state or treating foreign objects as part of the lease.
type routeInspection struct {
	ops         routeOps
	retireRule  *netlink.Rule
	retireRoute *netlink.Route
}

func (v *routeInspection) routes(table int) ([]netlink.Route, error) {
	routes, err := v.ops.RouteListFiltered(unix.AF_INET, &netlink.Route{Table: table}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return nil, err
	}
	if v.retireRoute != nil && v.retireRoute.Table == table {
		for i, route := range routes {
			if localDefaultMatches(route, v.retireRoute) {
				return slices.Delete(routes, i, i+1), nil
			}
		}
	}
	return routes, nil
}

func (v *routeInspection) existingPolicyRule(want *netlink.Rule) (bool, error) {
	var found bool
	var ruleErr error
	err := v.ops.dumpIPv4Rules(func(data []byte) bool {
		matched, err := v.matchingPolicyRule(data, want)
		if err != nil {
			ruleErr = err
			return false
		}
		found = found || matched
		return true
	})
	if err != nil {
		return false, err
	}
	return found && ruleErr == nil, ruleErr
}

var errInvalidPolicyRule = errors.New("invalid policy rule in netlink dump")

const disabledPolicyRuleSuppressor = ^uint32(0)

type policyRuleAttrs struct {
	table, priority, mark, mask        uint32
	suppressPrefixlen, suppressIfgroup uint32
	maskSet, extra                     bool
}

// decodePolicyRuleAttrs applies the header table fallback and distinguishes
// lookup selectors from attributes that only describe provenance or padding.
func decodePolicyRuleAttrs(attrs []byte, headerTable uint8) (policyRuleAttrs, error) {
	rule := policyRuleAttrs{
		table:             uint32(headerTable),
		suppressPrefixlen: disabledPolicyRuleSuppressor,
		suppressIfgroup:   disabledPolicyRuleSuppressor,
	}
	for len(attrs) > 0 {
		if len(attrs) < unix.SizeofRtAttr {
			return policyRuleAttrs{}, errInvalidPolicyRule
		}
		length := int(binary.NativeEndian.Uint16(attrs[:2]))
		aligned := (length + unix.NLA_ALIGNTO - 1) &^ (unix.NLA_ALIGNTO - 1)
		if length < unix.SizeofRtAttr || aligned > len(attrs) {
			return policyRuleAttrs{}, errInvalidPolicyRule
		}
		kind, value := binary.NativeEndian.Uint16(attrs[2:4]), attrs[unix.SizeofRtAttr:length]
		attrs = attrs[aligned:]
		var field *uint32
		switch kind {
		case unix.FRA_PRIORITY:
			field = &rule.priority
		case unix.FRA_TABLE:
			field = &rule.table
		case unix.FRA_FWMARK:
			field = &rule.mark
		case unix.FRA_FWMASK:
			field, rule.maskSet = &rule.mask, true
		case unix.FRA_SUPPRESS_PREFIXLEN:
			field = &rule.suppressPrefixlen
		case unix.FRA_SUPPRESS_IFGROUP:
			field = &rule.suppressIfgroup
		case unix.FRA_PROTOCOL, unix.FRA_PAD:
			continue // Provenance and padding do not affect the lookup.
		default:
			rule.extra = true // Do not borrow rules with extra or unknown selectors.
			continue
		}
		if len(value) != 4 {
			return policyRuleAttrs{}, errInvalidPolicyRule
		}
		*field = binary.NativeEndian.Uint32(value)
	}
	return rule, nil
}

func (v *routeInspection) matchingPolicyRule(data []byte, want *netlink.Rule) (bool, error) {
	if len(data) < unix.SizeofRtMsg {
		return false, errInvalidPolicyRule
	}
	// fib_rule_hdr shares the rtmsg layout; its action occupies rtmsg.Type.
	hdr := nl.DeserializeRtMsg(data)
	if int(hdr.Family) != want.Family {
		return false, nil
	}
	attrs, err := decodePolicyRuleAttrs(data[unix.SizeofRtMsg:], hdr.Table)
	if err != nil {
		return false, err
	}
	if attrs.priority > uint32(want.Priority) {
		return false, nil
	}
	if !attrs.maskSet && attrs.mark != 0 {
		attrs.mask = ^uint32(0) // A legacy fwmark without a mask compares all bits.
	}
	plainSelectors := !attrs.extra && hdr.Src_len == 0 && hdr.Dst_len == 0 && hdr.Tos == 0
	if attrs.priority < uint32(want.Priority) {
		// Check earlier rules that match the mark without any other selectors.
		inverted := hdr.Flags&unix.FIB_RULE_INVERT != 0
		markMatches := (attrs.mark^want.Mark)&attrs.mask == 0
		if !plainSelectors || hdr.Flags&^(unix.FIB_RULE_PERMANENT|unix.FIB_RULE_INVERT) != 0 || markMatches == inverted {
			return false, nil
		}
		switch hdr.Type {
		case unix.FR_ACT_BLACKHOLE, unix.FR_ACT_UNREACHABLE, unix.FR_ACT_PROHIBIT:
			return false, fmt.Errorf("terminal policy rule at priority %d shadows TPROXY mark %#x", attrs.priority, want.Mark)
		case unix.FR_ACT_TO_TBL:
			if attrs.table == unix.RT_TABLE_UNSPEC {
				break
			}
			shadows, err := v.defaultShadowsTProxy(int(attrs.table), attrs.suppressPrefixlen != disabledPolicyRuleSuppressor, int32(attrs.suppressIfgroup))
			if err != nil {
				return false, fmt.Errorf("inspect table %d for policy rule at priority %d: %w", attrs.table, attrs.priority, err)
			}
			if shadows {
				return false, fmt.Errorf("policy rule at priority %d shadows TPROXY mark %#x via default route in table %d", attrs.priority, want.Mark, attrs.table)
			}
		}
		return false, nil
	}
	exact := func(rule *netlink.Rule) bool {
		return hdr.Type == rule.Type && attrs.table == uint32(rule.Table) && attrs.mark == rule.Mark && attrs.mask == *rule.Mask &&
			plainSelectors && hdr.Flags&^unix.FIB_RULE_PERMANENT == 0 &&
			attrs.suppressPrefixlen == disabledPolicyRuleSuppressor && attrs.suppressIfgroup == disabledPolicyRuleSuppressor
	}
	if v.retireRule != nil && exact(v.retireRule) {
		v.retireRule = nil // Release deletes only one rule, not duplicates.
		return false, nil
	}
	// A different mask can still match a socket mark we produce. Inverted
	// selectors are conservatively treated as overlapping.
	if hdr.Flags&unix.FIB_RULE_INVERT == 0 && (attrs.mark^want.Mark)&(attrs.mask&*want.Mask) != 0 {
		return false, nil
	}
	if !exact(want) {
		// A delete on older kernels can also match a rule with extra selectors.
		return false, errors.New("conflicting policy rule already exists")
	}
	return true, nil
}

// defaultShadowsTProxy checks the generic IPv4 default selected by the table,
// not destination- or TOS-specific routes that may match individual packets.
func (v *routeInspection) defaultShadowsTProxy(table int, suppressDefault bool, suppressIfgroup int32) (bool, error) {
	routes, err := v.routes(table)
	if err != nil {
		return false, err
	}
	var best *netlink.Route
	for i := range routes {
		rt := &routes[i]
		if rt.Tos != 0 || rt.Flags&unix.RTNH_F_DEAD != 0 {
			continue
		}
		if !isIPv4Default(*rt) {
			continue
		}
		// A preferred throw default makes the entire lookup fall through,
		// even when the table also contains a higher-metric default.
		if best == nil || rt.Priority < best.Priority {
			best = rt
		}
	}
	if best == nil {
		return false, nil
	}
	switch best.Type {
	case unix.RTN_BLACKHOLE, unix.RTN_UNREACHABLE, unix.RTN_PROHIBIT:
		return true, nil // Suppressors apply only to successful lookups, not terminal errors.
	case unix.RTN_UNICAST:
		if suppressDefault {
			return false, nil
		}
	default:
		return false, nil
	}
	if suppressIfgroup == -1 {
		return true, nil
	}
	index := best.LinkIndex
	if len(best.MultiPath) != 0 {
		index = best.MultiPath[0].LinkIndex // fib4_rule_suppress uses the first nexthop.
	}
	if index == 0 {
		return true, nil
	}
	link, err := v.ops.LinkByIndex(index)
	if err != nil {
		return false, err
	}
	return link.Attrs().Group != uint32(suppressIfgroup), nil
}

// localDefault distinguishes an absent kernel slot from one occupied by an
// incompatible default. Higher-metric or more-specific routes use other slots.
func (v *routeInspection) localDefault(want *netlink.Route) (found, occupied bool, err error) {
	routes, err := v.routes(want.Table)
	if err != nil {
		return false, false, err
	}
	for _, rt := range routes {
		if isIPv4Default(rt) && rt.Priority == want.Priority && rt.Tos == want.Tos {
			occupied = true
			if localDefaultMatches(rt, want) {
				return true, true, nil
			}
		}
	}
	return false, occupied, nil
}

func localDefaultMatches(rt netlink.Route, want *netlink.Route) bool {
	return isIPv4Default(rt) && rt.Priority == want.Priority && rt.Tos == want.Tos &&
		rt.Type == want.Type && rt.Scope == want.Scope && rt.LinkIndex == want.LinkIndex &&
		len(rt.Gw) == 0 && len(rt.MultiPath) == 0
}

// Remove deletes every copy of the policy rule and removes the local route.
func (r TProxyRoute) Remove() error {
	for netlink.RuleDel(r.rule()) == nil {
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
