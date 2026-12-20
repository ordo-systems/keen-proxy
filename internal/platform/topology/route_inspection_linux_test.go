//go:build linux

package topology

import (
	"errors"
	"net"
	"reflect"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

type stubRouteOps struct {
	rules       [][]byte
	routes      []netlink.Route
	links       map[int]netlink.Link
	ruleDumpErr error
	routeErr    error
	linkErr     error
}

func (s *stubRouteOps) DumpIPv4Rules(visit func([]byte) bool) error {
	for _, raw := range s.rules {
		if !visit(raw) {
			break
		}
	}
	return s.ruleDumpErr
}

func (s *stubRouteOps) RouteListFiltered(_ int, filter *netlink.Route, _ uint64) ([]netlink.Route, error) {
	if s.routeErr != nil {
		return nil, s.routeErr
	}
	var out []netlink.Route
	for _, rt := range s.routes {
		if filter == nil || filter.Table == 0 || rt.Table == filter.Table {
			out = append(out, rt)
		}
	}
	return out, nil
}

func (s *stubRouteOps) LinkByIndex(index int) (netlink.Link, error) {
	if s.linkErr != nil {
		return nil, s.linkErr
	}
	link, ok := s.links[index]
	if !ok {
		return nil, errors.New("link not found")
	}
	return link, nil
}

func testPolicyRuleMessage(action uint8, table, mark, mask, priority uint32, extra ...*nl.RtAttr) []byte {
	hdr := nl.RtMsg{RtMsg: unix.RtMsg{Family: unix.AF_INET, Type: action}}
	if table < 256 {
		hdr.Table = uint8(table)
	}
	data := hdr.Serialize()
	for _, attr := range []*nl.RtAttr{
		nl.NewRtAttr(unix.FRA_TABLE, nl.Uint32Attr(table)),
		nl.NewRtAttr(unix.FRA_PRIORITY, nl.Uint32Attr(priority)),
		nl.NewRtAttr(unix.FRA_FWMARK, nl.Uint32Attr(mark)),
		nl.NewRtAttr(unix.FRA_FWMASK, nl.Uint32Attr(mask)),
	} {
		data = append(data, attr.Serialize()...)
	}
	for _, attr := range extra {
		data = append(data, attr.Serialize()...)
	}
	return data
}

func TestRouteInspectionProjectsRetiringRoute(t *testing.T) {
	owned := netlink.Route{Table: 101, Type: unix.RTN_LOCAL, Scope: netlink.SCOPE_HOST, LinkIndex: 1}
	extra := owned
	extra.Priority = 10
	other := owned
	other.Table = 102
	ops := &stubRouteOps{routes: []netlink.Route{extra, owned, other}}
	view := RouteInspection{Ops: ops, RetireRoute: &owned}

	got, err := view.Routes(101)
	if err != nil || !reflect.DeepEqual(got, []netlink.Route{extra}) {
		t.Fatalf("Routes(101) = (%v, %v), want [%v]", got, err, extra)
	}
	found, occupied, err := view.LocalDefault(&owned)
	if err != nil || found || occupied {
		t.Fatalf("LocalDefault after retirement = (%t, %t, %v), want (false, false, nil)", found, occupied, err)
	}
}

func TestRouteInspectionMatchesAndRejectsPolicyRules(t *testing.T) {
	const mark, table, priority = 0x400, 101, 10100
	mask := uint32(mark)
	want := &netlink.Rule{
		Family:   unix.AF_INET,
		Type:     unix.FR_ACT_TO_TBL,
		Mark:     mark,
		Mask:     &mask,
		Table:    table,
		Priority: priority,
	}
	exact := testPolicyRuleMessage(unix.FR_ACT_TO_TBL, table, mark, mask, priority)
	shadow := testPolicyRuleMessage(unix.FR_ACT_PROHIBIT, 0, mark, mask, priority-1)

	view := RouteInspection{Ops: &stubRouteOps{rules: [][]byte{exact}}}
	if found, err := view.ExistingPolicyRule(want); err != nil || !found {
		t.Fatalf("ExistingPolicyRule(exact) = (%t, %v), want (true, nil)", found, err)
	}

	view = RouteInspection{Ops: &stubRouteOps{rules: [][]byte{exact}}, RetireRule: want}
	if found, err := view.ExistingPolicyRule(want); err != nil || found || view.RetireRule != nil {
		t.Fatalf("ExistingPolicyRule(retired) = (%t, %v), retireRule=%v; want (false, nil, nil)", found, err, view.RetireRule)
	}

	view = RouteInspection{Ops: &stubRouteOps{rules: [][]byte{shadow, exact}}}
	if found, err := view.ExistingPolicyRule(want); found || err == nil {
		t.Fatalf("ExistingPolicyRule(shadowed) = (%t, %v), want shadow error", found, err)
	}

	if matched, err := view.MatchingPolicyRule(exact[:unix.SizeofRtMsg-1], want); matched || !errors.Is(err, ErrInvalidPolicyRule) {
		t.Fatalf("MatchingPolicyRule(short) = (%t, %v), want (false, ErrInvalidPolicyRule)", matched, err)
	}
}

func TestFindLocalDefaultMatchesCompatibleSlot(t *testing.T) {
	want := netlink.Route{Table: 101, Type: unix.RTN_LOCAL, Scope: netlink.SCOPE_HOST, LinkIndex: 1}
	conflict := netlink.Route{
		Table: 101, Type: unix.RTN_UNICAST, Scope: netlink.SCOPE_UNIVERSE,
		LinkIndex: 2, Gw: net.IPv4(192, 0, 2, 1),
	}
	if idx, occupied := FindLocalDefault([]netlink.Route{conflict}, &want); idx != -1 || !occupied {
		t.Fatalf("FindLocalDefault(conflict) = (%d, %t), want (-1, true)", idx, occupied)
	}
	if idx, occupied := FindLocalDefault([]netlink.Route{conflict, want}, &want); idx != 1 || !occupied {
		t.Fatalf("FindLocalDefault(match) = (%d, %t), want (1, true)", idx, occupied)
	}
}
