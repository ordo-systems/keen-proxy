package compile

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type routedClient struct {
	client model.Client
	class  string
}

func TestRoutingClientsWithoutOverlay(t *testing.T) {
	first := model.Client{MAC: "02:00:00:00:00:02", Name: "Identity", IP: "192.0.2.2"}
	second := model.Client{MAC: "02:00:00:00:00:01", Mode: model.ModeSplit}
	in := Input{Config: &model.Config{Clients: []model.Client{first, second}}}

	var got []routedClient
	for cl, class := range routingClients(in, map[string]string{"all": "clients-split"}) {
		got = append(got, routedClient{cl, class})
	}
	assertRoutedClients(t, got, []routedClient{{first, ""}, {second, ""}})
}

func TestRoutingClientsOverlayPrecedence(t *testing.T) {
	const (
		manualMode   = "02:bb:00:00:00:09"
		manualTarget = "02:bb:00:00:00:08"
		identity     = "02:bb:00:00:00:07"
		offline      = "02:bb:00:00:00:06"
		unknown      = "02:bb:00:00:00:05"
		unassigned   = "02:bb:00:00:00:04"
		uniqueOff    = "02:bb:00:00:00:03"
		multiSplit   = "02:bb:00:00:00:02"
		uniqueSplit  = "02:bb:00:00:00:01"
		emptyMulti   = "02:bb:00:00:00:10"
		offlineOnly  = "02:bb:00:00:00:11"
		unmanaged    = "02:bb:00:00:00:12"
	)
	mode := model.Client{MAC: "02-BB-00-00-00-09", Mode: model.ModeOff}
	target := model.Client{MAC: manualTarget, Target: "vpn"}
	pinned := model.Client{MAC: "02:BB:00:00:00:07", Name: "Pinned", IP: "192.0.2.7", DirectSourceIPv4: "system"}
	noNeighbor := model.Client{MAC: offline, Name: "Offline"}
	noMember := model.Client{MAC: unknown, Name: "Unmanaged"}
	noClass := model.Client{MAC: unassigned}
	ipOnly := model.Client{IP: "192.0.2.20"}
	persisted := []model.Client{mode, target, pinned, noNeighbor, noMember, noClass, ipOnly}
	clients := slices.Clone(persisted)
	one := devices.ARPBinding{IP: netip.MustParseAddr("192.0.2.30"), Interface: "br0"}
	two := devices.ARPBinding{IP: netip.MustParseAddr("192.0.2.31"), Interface: "br1"}
	in := Input{
		Config: &model.Config{Clients: clients},
		NDMSMembers: map[string]string{
			manualMode: "media", manualTarget: "all", identity: "media", offline: "",
			unassigned: "inactive", uniqueOff: "", multiSplit: "media", uniqueSplit: "all",
			emptyMulti: "all", offlineOnly: "all", "": "media",
		},
		Neighbors: devices.Neighbors{
			Unique: map[string]devices.ARPBinding{
				manualMode: one, identity: one, uniqueOff: one, uniqueSplit: one, unmanaged: one,
			},
			Multiple: map[string][]devices.ARPBinding{
				manualTarget: {one, two}, multiSplit: {one, two}, uniqueSplit: {one, two},
				emptyMulti: nil, unmanaged: {one, two},
			},
		},
	}
	seq := routingClients(in, map[string]string{"media": "clients-profile-1", "all": "clients-split"})
	want := []routedClient{
		{mode, ""},
		{target, ""},
		{model.Client{MAC: "02:BB:00:00:00:07", Name: "Pinned", IP: "192.0.2.7", Mode: model.ModeSplit, DirectSourceIPv4: "system"}, "clients-profile-1"},
		{model.Client{MAC: offline, Name: "Offline", Mode: model.ModeOff}, ""},
		{noMember, ""},
		{model.Client{MAC: unassigned, Mode: model.ModeOff}, ""},
		{ipOnly, ""},
		{model.Client{MAC: uniqueSplit, Mode: model.ModeSplit}, "clients-split"},
		{model.Client{MAC: multiSplit, Mode: model.ModeSplit}, "clients-profile-1"},
		{model.Client{MAC: uniqueOff, Mode: model.ModeOff}, ""},
	}
	for range 2 {
		var got []routedClient
		for cl, class := range seq {
			got = append(got, routedClient{cl, class})
		}
		assertRoutedClients(t, got, want)
		require.Equal(t, persisted, clients, "routing clients changed persisted rows")
	}
}

func TestRoutingClientsWithOneOverlayMember(t *testing.T) {
	const off = "02:00:00:00:00:01"
	in := Input{
		Config:      &model.Config{},
		NDMSMembers: map[string]string{off: "inactive"},
		Neighbors: devices.Neighbors{Multiple: map[string][]devices.ARPBinding{
			off: {{IP: netip.MustParseAddr("192.0.2.1"), Interface: "br0"}},
		}},
	}
	for _, tt := range []struct {
		name    string
		clients []model.Client
		want    model.Client
	}{
		{"overlay only", nil, model.Client{MAC: off, Mode: model.ModeOff}},
		{"single persisted identity", []model.Client{{MAC: off, Name: "Device"}}, model.Client{MAC: off, Name: "Device", Mode: model.ModeOff}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			in.Config.Clients = tt.clients
			var got []routedClient
			for cl, class := range routingClients(in, nil) {
				got = append(got, routedClient{cl, class})
			}
			assertRoutedClients(t, got, []routedClient{{tt.want, ""}})
		})
	}
}

func TestRoutingClientsStopsWhenYieldDeclines(t *testing.T) {
	first := routedClient{client: model.Client{MAC: "02:00:00:00:00:02", Mode: model.ModeFull, Target: "vpn"}}
	second := routedClient{client: model.Client{MAC: "02:00:00:00:00:01", Mode: model.ModeOff}}
	const firstOverlay, nextOverlay = "02:00:00:00:00:03", "02:00:00:00:00:04"
	overlay := routedClient{model.Client{MAC: firstOverlay, Mode: model.ModeSplit}, "clients-split"}
	in := Input{
		Config: &model.Config{Clients: []model.Client{first.client, second.client}},
		Neighbors: devices.Neighbors{Unique: map[string]devices.ARPBinding{
			firstOverlay: {IP: netip.MustParseAddr("192.0.2.3")},
			nextOverlay:  {IP: netip.MustParseAddr("192.0.2.4")},
		}},
	}
	members := map[string]string{firstOverlay: "all", nextOverlay: "all"}
	for _, tt := range []struct {
		name    string
		members map[string]string
		want    []routedClient
	}{
		{"legacy", nil, []routedClient{first}},
		{"persisted with overlay", members, []routedClient{first}},
		{"first synthesized", members, []routedClient{first, second, overlay}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			in.NDMSMembers = tt.members
			var got []routedClient
			routingClients(in, map[string]string{"all": "clients-split"})(func(cl model.Client, class string) bool {
				got = append(got, routedClient{cl, class})
				return len(got) < len(tt.want)
			})
			assertRoutedClients(t, got, tt.want)
		})
	}
}

func assertRoutedClients(t *testing.T, got, want []routedClient) {
	t.Helper()
	if len(want) == 0 {
		assert.Empty(t, got, "routing clients")
		return
	}
	assert.Equal(t, want, got, "routing clients")
}
