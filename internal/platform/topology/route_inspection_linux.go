//go:build linux

package topology

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"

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
	Ops RouteOps
	// RetireRules each project out at most one matching live rule.
	RetireRules []*netlink.Rule
	RetireRoute *netlink.Route
	// AllowLegacyUnscoped tolerates the rule older releases installed without
	// an ingress interface, for callers that remove it before adding scoped
	// rules. Readiness checks must leave it unset: that rule still captures
	// router-originated traffic.
	AllowLegacyUnscoped bool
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
// without a shadowing earlier rule or conflicting equal-priority entry. Each
// call projects RetireRules onto a fresh dump.
func (v *RouteInspection) ExistingPolicyRule(want *netlink.Rule) (bool, error) {
	pass := *v
	pass.RetireRules = slices.Clone(v.RetireRules)
	var found bool
	var ruleErr error
	err := pass.Ops.DumpIPv4Rules(func(data []byte) bool {
		matched, err := pass.MatchingPolicyRule(data, want)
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

// RemovableUnscopedRules counts copies of the legacy unscoped rule. A delete
// request without an interface removes the first rule matching its other
// selectors. If any other such rule exists, in either order, a concurrent
// change could redirect the deletion to it, so that combination is an error.
func (v *RouteInspection) RemovableUnscopedRules(legacy *netlink.Rule) (int, error) {
	pass := *v
	pass.RetireRules = slices.Clone(v.RetireRules)
	var count int
	var other bool
	var ruleErr error
	err := pass.Ops.DumpIPv4Rules(func(data []byte) bool {
		hdr, attrs, err := decodePolicyRule(data, legacy.Family)
		if err != nil {
			ruleErr = err
			return false
		}
		if hdr == nil || attrs.priority != uint32(legacy.Priority) || pass.retire(hdr, &attrs) {
			return true
		}
		switch {
		case !attrs.sameLookup(hdr, legacy):
		case !attrs.exact(hdr, legacy):
			other = true
		default:
			count++
		}
		return true
	})
	if err := errors.Join(err, ruleErr); err != nil {
		return 0, err
	}
	if count != 0 && other {
		return 0, errors.New("cannot safely remove the unscoped policy rule: another rule has the same mark and table")
	}
	return count, nil
}

// ErrInvalidPolicyRule reports a malformed policy rule message in a netlink dump.
var ErrInvalidPolicyRule = errors.New("invalid policy rule in netlink dump")

const disabledPolicyRuleSuppressor = ^uint32(0)

type policyRuleAttrs struct {
	table, priority, mark, mask        uint32
	suppressPrefixlen, suppressIfgroup uint32
	iifName                            string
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
		case unix.FRA_IIFNAME:
			rule.iifName = strings.TrimSuffix(string(value), "\x00")
			if rule.iifName == "" {
				return policyRuleAttrs{}, ErrInvalidPolicyRule
			}
			continue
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

// decodePolicyRule decodes one netlink rule message. The header is nil for a
// rule of another address family, whose attributes are not inspected.
func decodePolicyRule(data []byte, family int) (*nl.RtMsg, policyRuleAttrs, error) {
	if len(data) < unix.SizeofRtMsg {
		return nil, policyRuleAttrs{}, ErrInvalidPolicyRule
	}
	// fib_rule_hdr shares the rtmsg layout; its action occupies rtmsg.Type.
	hdr := nl.DeserializeRtMsg(data)
	if int(hdr.Family) != family {
		return nil, policyRuleAttrs{}, nil
	}
	attrs, err := decodePolicyRuleAttrs(data[unix.SizeofRtMsg:], hdr.Table)
	if err != nil {
		return nil, policyRuleAttrs{}, err
	}
	if !attrs.maskSet && attrs.mark != 0 {
		attrs.mask = ^uint32(0) // A legacy fwmark without a mask compares all bits.
	}
	return hdr, attrs, nil
}

// MatchingPolicyRule classifies one raw netlink policy rule message against
// want. A projected retirement is consumed from RetireRules.
func (v *RouteInspection) MatchingPolicyRule(data []byte, want *netlink.Rule) (bool, error) {
	hdr, attrs, err := decodePolicyRule(data, want.Family)
	if err != nil || hdr == nil {
		return false, err
	}
	priority := uint32(want.Priority)
	if attrs.priority > priority {
		return false, nil
	}
	if attrs.priority < priority {
		return false, v.checkEarlierRuleShadow(hdr, &attrs, want)
	}
	return v.matchEqualPriorityPolicyRule(hdr, &attrs, want)
}

// markSelectors derives the inputs shared by earlier and equal-priority checks.
func (attrs *policyRuleAttrs) markSelectors(hdr *nl.RtMsg, mark uint32) (inverted, plainSelectors bool, markDiff uint32) {
	inverted = hdr.Flags&unix.FIB_RULE_INVERT != 0
	ignored := uint32(unix.FIB_RULE_PERMANENT | unix.FIB_RULE_INVERT)
	if attrs.iifName != "" {
		// The interface is currently absent; the rule applies again once it returns.
		ignored |= unix.FIB_RULE_IIF_DETACHED
	}
	plainSelectors = !attrs.extra && hdr.Src_len == 0 && hdr.Dst_len == 0 && hdr.Tos == 0 && hdr.Flags&^ignored == 0
	markDiff = (attrs.mark ^ mark) & attrs.mask
	return inverted, plainSelectors, markDiff
}

// sameLookup compares the fields a delete request always carries.
func (attrs *policyRuleAttrs) sameLookup(hdr *nl.RtMsg, rule *netlink.Rule) bool {
	return hdr.Type == rule.Type && attrs.table == uint32(rule.Table) && attrs.mark == rule.Mark && attrs.mask == *rule.Mask
}

// exact reports whether the dumped rule has the selectors and action of rule and nothing else.
func (attrs *policyRuleAttrs) exact(hdr *nl.RtMsg, rule *netlink.Rule) bool {
	inverted, plainSelectors, _ := attrs.markSelectors(hdr, rule.Mark)
	return attrs.sameLookup(hdr, rule) && attrs.iifName == rule.IifName && plainSelectors && !inverted &&
		attrs.suppressPrefixlen == disabledPolicyRuleSuppressor && attrs.suppressIfgroup == disabledPolicyRuleSuppressor
}

// retire consumes one projected rule: a release deletes only one live rule
// for each rule it owns, never duplicates.
func (v *RouteInspection) retire(hdr *nl.RtMsg, attrs *policyRuleAttrs) bool {
	i := slices.IndexFunc(v.RetireRules, func(rule *netlink.Rule) bool { return attrs.exact(hdr, rule) })
	if i < 0 {
		return false
	}
	v.RetireRules = slices.Delete(v.RetireRules, i, i+1)
	return true
}

// matchEqualPriorityPolicyRule projects retirement before checking compatibility.
func (v *RouteInspection) matchEqualPriorityPolicyRule(hdr *nl.RtMsg, attrs *policyRuleAttrs, want *netlink.Rule) (bool, error) {
	if v.retire(hdr, attrs) {
		return false, nil
	}
	inverted, _, markDiff := attrs.markSelectors(hdr, want.Mark)
	// Rules for different ingress interfaces match different packets, and a
	// delete request naming one interface cannot remove the other's rule.
	if !inverted && want.IifName != "" && attrs.iifName != "" && attrs.iifName != want.IifName {
		return false, nil
	}
	// A different mask can still match a socket mark we produce. Inverted
	// selectors are conservatively treated as overlapping.
	if !inverted && markDiff&*want.Mask != 0 {
		return false, nil
	}
	if v.AllowLegacyUnscoped && want.IifName != "" {
		legacy := *want
		legacy.IifName = ""
		if attrs.exact(hdr, &legacy) {
			return false, nil
		}
	}
	if !attrs.exact(hdr, want) {
		// A delete on older kernels can also match a rule with extra selectors.
		return false, errors.New("conflicting policy rule already exists")
	}
	return true, nil
}

// checkEarlierRuleShadow reports whether an earlier rule selects the packets of
// want by mark and ingress alone and blocks TPROXY.
func (v *RouteInspection) checkEarlierRuleShadow(hdr *nl.RtMsg, attrs *policyRuleAttrs, want *netlink.Rule) error {
	mark := want.Mark
	inverted, plainSelectors, markDiff := attrs.markSelectors(hdr, mark)
	// Inversion applies to the combined mark and interface selectors.
	matches := markDiff == 0 && (attrs.iifName == "" || attrs.iifName == want.IifName)
	if !plainSelectors || matches == inverted {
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
