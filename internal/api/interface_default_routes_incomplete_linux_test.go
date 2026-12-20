package api

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
)

func TestRouterInterfaceIncompleteDefaultRoutes(t *testing.T) {
	for _, name := range []string{"unknown nexthop", "family dump error"} {
		t.Run(name, func(t *testing.T) {
			defaults, complete := readDefaultInterfaces(func(family int, _ *netlink.Route, _ uint64, visit func(netlink.Route) bool) error {
				switch family {
				case netlink.FAMILY_V4:
					if name == "unknown nexthop" && !visit(netlink.Route{}) {
						return nil
					}
					visit(netlink.Route{LinkIndex: 11})
					if name == "family dump error" {
						return errors.New("synthetic route dump interrupted")
					}
				case netlink.FAMILY_V6:
					visit(netlink.Route{LinkIndex: 22})
				default:
					require.Failf(t, "unexpected address family", "family: %d", family)
				}
				return nil
			})
			want := map[int]bool{11: true, 22: true}
			require.False(t, complete, "default routes = %v, want incomplete", defaults)
			require.Equal(t, want, defaults, "default routes")
		})
	}
}
