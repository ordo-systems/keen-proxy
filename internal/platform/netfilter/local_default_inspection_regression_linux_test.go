//go:build linux

package netfilter

import (
	"errors"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestLocalDefaultReportsSlotState(t *testing.T) {
	want := netlink.Route{Table: 101, Type: unix.RTN_LOCAL, Scope: netlink.SCOPE_HOST, LinkIndex: 2}
	specific, otherMetric, otherTOS, incompatible := want, want, want, want
	specific.Dst = &net.IPNet{IP: net.IPv4(192, 0, 2, 0).To4(), Mask: net.CIDRMask(24, 32)}
	otherMetric.Priority = 10
	otherTOS.Tos = 16
	incompatible.Scope = netlink.SCOPE_LINK
	listErr := errors.New("synthetic route list failure")
	for _, tt := range []struct {
		name            string
		fixture         routingFixture
		found, occupied bool
		err             error
	}{
		{"other_slots_only", routingFixture{routes: []netlink.Route{specific, otherMetric, otherTOS}}, false, false, nil},
		{"compatible_after_incompatible", routingFixture{routes: []netlink.Route{incompatible, want}}, true, true, nil},
		{"incompatible_then_other_metric", routingFixture{routes: []netlink.Route{incompatible, otherMetric}}, false, true, nil},
		{"list_failed", routingFixture{routeListErr: listErr}, false, false, listErr},
	} {
		t.Run(tt.name, func(t *testing.T) {
			view := routeInspection{ops: &tt.fixture}
			found, occupied, err := view.localDefault(&want)
			require.Equal(t, tt.found, found)
			require.Equal(t, tt.occupied, occupied)
			if tt.err == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tt.err)
			}
			assert.Empty(t, tt.fixture.calls, "inspection changed objects")
		})
	}
}
