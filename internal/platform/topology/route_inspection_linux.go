//go:build linux

package topology

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// RouteOps provides read-only netlink queries for policy rule and route
// inspection.
type RouteOps interface {
	DumpIPv4Rules(func([]byte) bool) error
	RouteListFiltered(int, *netlink.Route, uint64) ([]netlink.Route, error)
	LinkByIndex(int) (netlink.Link, error)
}

// RouteInspection models the kernel state after releasing a known lease,
// without changing the state or treating foreign objects as part of the lease.
type RouteInspection struct {
	Ops         RouteOps
	RetireRule  *netlink.Rule
	RetireRoute *netlink.Route
}

// Routes lists IPv4 routes in table after projecting any retiring local default
// route out of the snapshot.
func (v *RouteInspection) Routes(table int) ([]netlink.Route, error) {
	routes, err := v.Ops.RouteListFiltered(unix.AF_INET, &netlink.Route{Table: table}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return nil, err
	}
	if v.RetireRoute != nil && v.RetireRoute.Table == table {
		if i, _ := FindLocalDefault(routes, v.RetireRoute); i >= 0 {
			return slices.Delete(routes, i, i+1), nil
		}
	}
	return routes, nil
}

// ExistingPolicyRule checks whether want already exists in the IPv4 rule table
// without a shadowing earlier rule or conflicting equal-priority entry.
func (v *RouteInspection) ExistingPolicyRule(want *netlink.Rule) (bool, error) {
	var found bool
	var ruleErr error
	err := v.Ops.DumpIPv4Rules(func(data []byte) bool {
		matched, err := v.MatchingPolicyRule(data, want)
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

// ErrInvalidPolicyRule reports a malformed policy rule message in a netlink dump.
var ErrInvalidPolicyRule = errors.New("invalid policy rule in netlink dump")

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
			return policyRuleAttrs{}, ErrInvalidPolicyRule
		}
		length := int(binary.NativeEndian.Uint16(attrs[:2]))
		aligned := (length + unix.NLA_ALIGNTO - 1) &^ (unix.NLA_ALIGNTO - 1)
		if length < unix.SizeofRtAttr || aligned > len(attrs) {
			return policyRuleAttrs{}, ErrInvalidPolicyRule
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
			return policyRuleAttrs{}, ErrInvalidPolicyRule
		}
		*field = binary.NativeEndian.Uint32(value)
	}
	return rule, nil
}

// MatchingPolicyRule classifies one raw netlink policy rule message against want.
func (v *RouteInspection) MatchingPolicyRule(data []byte, want *netlink.Rule) (bool, error) {
	if len(data) < unix.SizeofRtMsg {
		return false, ErrInvalidPolicyRule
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
	priority := uint32(want.Priority)
	if attrs.priority > priority {
		return false, nil
	}
	if !attrs.maskSet && attrs.mark != 0 {
		attrs.mask = ^uint32(0) // A legacy fwmark without a mask compares all bits.
	}
	if attrs.priority < priority {
		return false, v.checkEarlierRuleShadow(hdr, &attrs, want.Mark)
	}
	return v.matchEqualPriorityPolicyRule(hdr, &attrs, want)
}

// markSelectors derives the inputs shared by earlier and equal-priority checks.
func (attrs *policyRuleAttrs) markSelectors(hdr *nl.RtMsg, mark uint32) (inverted, plainSelectors bool, markDiff uint32) {
	inverted = hdr.Flags&unix.FIB_RULE_INVERT != 0
	plainSelectors = !attrs.extra && hdr.Src_len == 0 && hdr.Dst_len == 0 && hdr.Tos == 0 &&
		hdr.Flags&^(unix.FIB_RULE_PERMANENT|unix.FIB_RULE_INVERT) == 0
	markDiff = (attrs.mark ^ mark) & attrs.mask
	return inverted, plainSelectors, markDiff
}

// matchEqualPriorityPolicyRule projects retirement before checking compatibility.
func (v *RouteInspection) matchEqualPriorityPolicyRule(hdr *nl.RtMsg, attrs *policyRuleAttrs, want *netlink.Rule) (bool, error) {
	inverted, plainSelectors, markDiff := attrs.markSelectors(hdr, want.Mark)
	exact := func(rule *netlink.Rule) bool {
		return hdr.Type == rule.Type && attrs.table == uint32(rule.Table) && attrs.mark == rule.Mark && attrs.mask == *rule.Mask &&
			plainSelectors && !inverted &&
			attrs.suppressPrefixlen == disabledPolicyRuleSuppressor && attrs.suppressIfgroup == disabledPolicyRuleSuppressor
	}
	if v.RetireRule != nil && exact(v.RetireRule) {
		v.RetireRule = nil // Release deletes only one rule, not duplicates.
		return false, nil
	}
	// A different mask can still match a socket mark we produce. Inverted
	// selectors are conservatively treated as overlapping.
	if !inverted && markDiff&*want.Mask != 0 {
		return false, nil
	}
	if !exact(want) {
		// A delete on older kernels can also match a rule with extra selectors.
		return false, errors.New("conflicting policy rule already exists")
	}
	return true, nil
}

// checkEarlierRuleShadow reports whether an earlier rule matches the mark without
// other selectors and blocks TPROXY.
func (v *RouteInspection) checkEarlierRuleShadow(hdr *nl.RtMsg, attrs *policyRuleAttrs, mark uint32) error {
	inverted, plainSelectors, markDiff := attrs.markSelectors(hdr, mark)
	markMatches := markDiff == 0
	if !plainSelectors || markMatches == inverted {
		return nil
	}
	switch hdr.Type {
	case unix.FR_ACT_BLACKHOLE, unix.FR_ACT_UNREACHABLE, unix.FR_ACT_PROHIBIT:
		return fmt.Errorf("terminal policy rule at priority %d shadows TPROXY mark %#x", attrs.priority, mark)
	case unix.FR_ACT_TO_TBL:
		if attrs.table == unix.RT_TABLE_UNSPEC {
			break
		}
		shadows, err := v.DefaultShadowsTProxy(int(attrs.table), attrs.suppressPrefixlen != disabledPolicyRuleSuppressor, int32(attrs.suppressIfgroup))
		if err != nil {
			return fmt.Errorf("inspect table %d for policy rule at priority %d: %w", attrs.table, attrs.priority, err)
		}
		if shadows {
			return fmt.Errorf("policy rule at priority %d shadows TPROXY mark %#x via default route in table %d", attrs.priority, mark, attrs.table)
		}
	}
	return nil
}

// DefaultShadowsTProxy checks the generic IPv4 default selected by the table,
// not destination- or TOS-specific routes that may match individual packets.
func (v *RouteInspection) DefaultShadowsTProxy(table int, suppressDefault bool, suppressIfgroup int32) (bool, error) {
	routes, err := v.Routes(table)
	if err != nil {
		return false, err
	}
	var best *netlink.Route
	for i := range routes {
		rt := &routes[i]
		if rt.Tos != 0 || rt.Flags&unix.RTNH_F_DEAD != 0 {
			continue
		}
		if !IsIPv4Default(*rt) {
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
	link, err := v.Ops.LinkByIndex(index)
	if err != nil {
		return false, err
	}
	return link.Attrs().Group != uint32(suppressIfgroup), nil
}

// LocalDefault distinguishes an absent kernel slot from one occupied by an
// incompatible default. Higher-metric or more-specific routes use other slots.
func (v *RouteInspection) LocalDefault(want *netlink.Route) (found, occupied bool, err error) {
	routes, err := v.Routes(want.Table)
	if err != nil {
		return false, false, err
	}
	index, occupied := FindLocalDefault(routes, want)
	return index >= 0, occupied, nil
}

// FindLocalDefault returns the first compatible default and whether its slot is occupied.
func FindLocalDefault(routes []netlink.Route, want *netlink.Route) (index int, occupied bool) {
	for i, rt := range routes {
		if !IsIPv4Default(rt) || rt.Priority != want.Priority || rt.Tos != want.Tos {
			continue
		}
		occupied = true
		if rt.Type == want.Type && rt.Scope == want.Scope && rt.LinkIndex == want.LinkIndex &&
			len(rt.Gw) == 0 && len(rt.MultiPath) == 0 {
			return i, true
		}
	}
	return -1, occupied
}
