//go:build linux

package netfilter

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"

	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
)

func TestMatchingPolicyRuleRegressionClassification(t *testing.T) {
	const mark, table, priority = 0x400, 1001, 10100
	want := (TProxyRoute{Mark: mark, Table: table}).rule()
	want.Type = unix.FR_ACT_TO_TBL

	lookup := func(extra ...*nl.RtAttr) []byte {
		return policyRuleMessage(unix.FR_ACT_TO_TBL, table, mark, mark, priority, extra...)
	}
	permanent := lookup(
		nl.NewRtAttr(unix.FRA_SUPPRESS_PREFIXLEN, nl.Uint32Attr(^uint32(0))),
		nl.NewRtAttr(unix.FRA_SUPPRESS_IFGROUP, nl.Uint32Attr(^uint32(0))),
		nl.NewRtAttr(unix.FRA_PAD, nil),
	)
	nl.DeserializeRtMsg(permanent).Flags = unix.FIB_RULE_PERMANENT
	ipv6 := lookup()
	nl.DeserializeRtMsg(ipv6).Family = unix.AF_INET6
	withTOS := lookup()
	nl.DeserializeRtMsg(withTOS).Tos = 0x10
	invertedLookup := lookup()
	nl.DeserializeRtMsg(invertedLookup).Flags = unix.FIB_RULE_INVERT
	unknownFlag := lookup()
	nl.DeserializeRtMsg(unknownFlag).Flags = 1 << 31
	inverted := func(at uint32) []byte {
		data := policyRuleMessage(unix.FR_ACT_PROHIBIT, 0, mark, mark, at)
		nl.DeserializeRtMsg(data).Flags = unix.FIB_RULE_INVERT
		return data
	}
	iif := nl.NewRtAttr(unix.FRA_IIFNAME, []byte("lan0\x00"))

	const conflict = "conflicting policy rule"
	for _, tc := range []struct {
		name    string
		data    []byte
		matches bool
		err     string
	}{
		{name: "extended table comes from the attribute", data: lookup(), matches: true},
		{name: "permanent rule with disabled suppressors and padding", data: permanent, matches: true},
		{name: "different address family", data: ipv6},
		{name: "different family ignores malformed attributes", data: slices.Concat(ipv6, []byte{0})},
		{name: "later terminal rule is ignored", data: policyRuleMessage(unix.FR_ACT_PROHIBIT, 0, mark, mark, priority+1)},
		{name: "earlier matching terminal rule shadows", data: policyRuleMessage(unix.FR_ACT_PROHIBIT, 0, mark, mark, priority-1), err: "terminal policy rule at priority 10099"},
		{name: "earlier lookup with unspecified table does not shadow", data: policyRuleMessage(unix.FR_ACT_TO_TBL, unix.RT_TABLE_UNSPEC, mark, mark, priority-1)},
		{name: "earlier inverted matching mark does not shadow", data: inverted(priority - 1)},
		{name: "earlier terminal with interface selector is ignored", data: policyRuleMessage(unix.FR_ACT_PROHIBIT, 0, mark, mark, priority-1, iif)},
		{name: "equal priority inverted rule still conflicts", data: inverted(priority), err: conflict},
		{name: "otherwise identical inverted lookup conflicts", data: invertedLookup, err: conflict},
		{name: "otherwise identical lookup with unknown flag conflicts", data: unknownFlag, err: conflict},
		{name: "equal priority disjoint mark does not conflict", data: policyRuleMessage(unix.FR_ACT_PROHIBIT, 0, 0, mark, priority)},
		{name: "equal priority different marks overlap under shared mask bits", data: policyRuleMessage(unix.FR_ACT_TO_TBL, table, 0x600, 0x600, priority), err: conflict},
		{name: "equal priority TOS selector conflicts", data: withTOS, err: conflict},
		{name: "equal priority interface selector conflicts", data: lookup(iif), err: conflict},
		{name: "equal priority active prefix suppressor conflicts", data: lookup(nl.NewRtAttr(unix.FRA_SUPPRESS_PREFIXLEN, nl.Uint32Attr(0))), err: conflict},
		{name: "equal priority active interface group suppressor conflicts", data: lookup(nl.NewRtAttr(unix.FRA_SUPPRESS_IFGROUP, nl.Uint32Attr(0))), err: conflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// These cases require no route lookup; no route operations are supplied.
			view := (&routeInspection{}).view()
			matched, err := view.MatchingPolicyRule(tc.data, want)
			checkPolicyRuleRegressionOutcome(t, matched, err, tc.matches, tc.err)
		})
	}
}

func TestMatchingPolicyRuleRegressionLegacyEncoding(t *testing.T) {
	const mark, table = 0x400, 101
	want := (TProxyRoute{Mark: mark, Table: table}).rule()
	want.Type = unix.FR_ACT_TO_TBL
	hdr := nl.RtMsg{RtMsg: unix.RtMsg{Family: unix.AF_INET, Table: table, Type: unix.FR_ACT_TO_TBL}}
	// Older dumps may omit both the extended table attribute and the mark mask.
	data := append(hdr.Serialize(), nl.NewRtAttr(unix.FRA_PRIORITY, nl.Uint32Attr(10100)).Serialize()...)
	data = append(data, nl.NewRtAttr(unix.FRA_FWMARK, nl.Uint32Attr(mark)).Serialize()...)

	allBits := ^uint32(0)
	view := (&routeInspection{}).view()
	matched, err := view.MatchingPolicyRule(data, want)
	checkPolicyRuleRegressionOutcome(t, matched, err, false, "conflicting policy rule")
	want.Mask = &allBits
	matched, err = view.MatchingPolicyRule(data, want)
	checkPolicyRuleRegressionOutcome(t, matched, err, true, "")
}

func TestMatchingPolicyRuleRegressionDumpOrder(t *testing.T) {
	const mark, table, priority = 0x400, 101, 10100
	want := (TProxyRoute{Mark: mark, Table: table}).rule()
	want.Type = unix.FR_ACT_TO_TBL
	exact := policyRuleMessage(unix.FR_ACT_TO_TBL, table, mark, mark, priority)
	terminal := policyRuleMessage(unix.FR_ACT_BLACKHOLE, 0, mark, mark, priority)
	earlier := policyRuleMessage(unix.FR_ACT_UNREACHABLE, 0, mark, mark, priority-2)
	next := policyRuleMessage(unix.FR_ACT_PROHIBIT, 0, mark, mark, priority-1)

	for _, tc := range []struct {
		name    string
		rules   [][]byte
		retired bool
		matches bool
		err     string
	}{
		{name: "only matching rule is retired", rules: [][]byte{exact}, retired: true},
		{name: "retirement leaves one compatible duplicate", rules: [][]byte{exact, exact}, retired: true, matches: true},
		{name: "compatible rule does not hide a later entry at the same priority", rules: [][]byte{exact, terminal}, err: "conflicting policy rule"},
		{name: "first shadow wins in dump order", rules: [][]byte{next, earlier, exact}, err: "terminal policy rule at priority 10099"},
		{name: "first shadow wins in reversed dump order", rules: [][]byte{earlier, next, exact}, err: "terminal policy rule at priority 10098"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			view := routeInspection{ops: &routingFixture{rules: tc.rules}}
			if tc.retired {
				view.retireRule = want
			}
			matched, err := view.existingPolicyRule(want)
			checkPolicyRuleRegressionOutcome(t, matched, err, tc.matches, tc.err)
		})
	}
}

func TestMatchingPolicyRuleRegressionIncompleteDump(t *testing.T) {
	const mark, table, priority = 0x400, 101, 10100
	want := (TProxyRoute{Mark: mark, Table: table}).rule()
	want.Type = unix.FR_ACT_TO_TBL
	exact := policyRuleMessage(unix.FR_ACT_TO_TBL, table, mark, mark, priority)
	later := policyRuleMessage(unix.FR_ACT_TO_TBL, table, mark, mark, priority+1)
	attr := nl.NewRtAttr(unix.FRA_PRIORITY, nl.Uint32Attr(priority)).Serialize()

	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"short rule header", exact[:unix.SizeofRtMsg-1]},
		{"short attribute header", slices.Concat(exact, attr[:unix.SizeofRtAttr-1])},
		{"later rule with short attribute header", slices.Concat(later, attr[:unix.SizeofRtAttr-1])},
		{"short attribute value", slices.Concat(exact, attr[:len(attr)-1])},
		{"missing numeric value", slices.Concat(exact, nl.NewRtAttr(unix.FRA_FWMASK, nil).Serialize())},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A compatible entry must not hide a decoding error later in the dump.
			view := routeInspection{ops: &routingFixture{rules: [][]byte{exact, tc.data}}}
			matched, err := view.existingPolicyRule(want)
			if matched || !errors.Is(err, topology.ErrInvalidPolicyRule) {
				t.Fatalf("existingPolicyRule = (%t, %v), want (false, %v)", matched, err, topology.ErrInvalidPolicyRule)
			}
		})
	}
}

func checkPolicyRuleRegressionOutcome(t *testing.T, matched bool, err error, wantMatch bool, wantErr string) {
	t.Helper()
	if matched != wantMatch {
		t.Errorf("matched = %t, want %t (error: %v)", matched, wantMatch, err)
	}
	if wantErr == "" {
		if err != nil {
			t.Errorf("error = %v, want nil", err)
		}
	} else if err == nil || !strings.Contains(err.Error(), wantErr) {
		t.Errorf("error = %v, want message containing %q", err, wantErr)
	}
}
