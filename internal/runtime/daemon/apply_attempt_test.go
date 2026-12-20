package daemon

import (
	"errors"
	"net/netip"
	"os"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestApplyDeniedAccessSkipsDraftNormalization(t *testing.T) {
	d, _ := applyEntryFixture(t)
	const oldURL, newURL = "https://old.example/feed", "https://new.example/feed"
	d.cfg.Subscriptions = []model.Subscription{{
		ID: "feed", Name: "Fixture", Mode: model.SubscriptionManual, URL: oldURL,
		Selected: "member", ManualBackups: []string{"backup"},
	}}
	d.cfg.Connections = []model.Connection{{
		ID: "member", Type: model.ConnLink, Subscription: "feed",
		Link: "vless://11111111-2222-3333-4444-555555555555@198.51.100.2:8443?type=tcp",
	}}
	draft := d.cfg.Clone()
	draft.Subscriptions[0].URL = newURL
	draft.Subscriptions[0].ManualBackups = []string{"next-backup"}
	draft.API.Listen = "not-an-address"
	reads := 0
	d.readTopology = func(*model.Config) (topology.Topology, error) {
		reads++
		return topology.Topology{}, errApplyEntryTopology
	}
	require.ErrorIs(t, d.Apply(RestrictPanelAccess(applyEntryContext(t)), draft), ErrPanelAccess)
	require.Len(t, draft.Subscriptions, 1, "denied Apply changed draft subscriptions: %+v", draft.Subscriptions)
	sub := draft.Subscriptions[0]
	require.Equal(t, newURL, sub.URL, "denied Apply normalized the caller draft: subscription=%+v connections=%+v", sub, draft.Connections)
	require.Equal(t, "member", sub.Selected, "denied Apply normalized the caller draft: subscription=%+v connections=%+v", sub, draft.Connections)
	require.False(t, sub.SelectionRequired, "denied Apply normalized the caller draft: subscription=%+v connections=%+v", sub, draft.Connections)
	require.Equal(t, []string{"next-backup"}, sub.ManualBackups, "denied Apply normalized the caller draft: subscription=%+v connections=%+v", sub, draft.Connections)
	require.Len(t, draft.Connections, 1, "denied Apply normalized the caller draft: subscription=%+v connections=%+v", sub, draft.Connections)
	require.Equal(t, "feed", draft.Connections[0].Subscription, "denied Apply normalized the caller draft: subscription=%+v connections=%+v", sub, draft.Connections)
	assert.Zero(t, reads, "denied Apply reached topology preflight")
	expectApplyEntryRejection(t, d, ErrPanelAccess.Error())
	live := d.Config()
	if assert.NotNil(t, live, "denied Apply changed the committed configuration") {
		assert.Equal(t, "fixture:1", live.Revision, "denied Apply changed the committed configuration")
		if assert.Len(t, live.Subscriptions, 1, "denied Apply changed the committed configuration") {
			assert.Equal(t, oldURL, live.Subscriptions[0].URL, "denied Apply changed the committed configuration")
		}
	}
}

func TestApplyLateRecoveryFailureRestoresNeighborsAndInactiveState(t *testing.T) {
	holdMemoryLimit(t)
	const mac = "02:00:00:00:00:11"
	oldIP := netip.MustParseAddr("192.0.2.11")
	newIP := netip.MustParseAddr("198.51.100.20")
	cfg := quietConfig(t)
	cfg.Intercept.Mode = model.InterceptRedirect
	cfg.LAN.Interface = "lan-before"
	path := writeSavedConfig(t, cfg)
	runner := &recoveryFirewall{jumps: make(map[[3]string]bool), chains: make(map[[2]string]bool)}
	d := newMemoryDaemon(t, path, runner)
	t.Cleanup(d.shutdown)
	// Seed the state a management-only startup hands to recovery.
	cfg.Revision = d.nextRevisionLocked()
	d.cfg = cfg
	d.live.Store(cfg)
	activated := make(chan struct{})
	d.apply.startupBlocked = activated
	require.NoError(t, os.WriteFile(d.opt.ARPPath,
		[]byte("IP address HW type Flags HW address Mask Device\n198.51.100.20 0x1 0x2 "+mac+" * lan-after\n"), 0o600))
	previousNeighbors := devices.Neighbors{Unique: map[string]devices.ARPBinding{
		mac: {IP: oldIP, Interface: "lan-before"},
	}}
	d.neighbors = previousNeighbors
	var topologyReads []string
	readTopology := d.readTopology
	d.readTopology = func(candidate *model.Config) (topology.Topology, error) {
		topologyReads = append(topologyReads, candidate.LAN.Interface)
		return readTopology(candidate)
	}
	lateFailure := errors.New("synthetic late save failure")
	refreshed := false
	d.saveConfig = func(string, *model.Config) error {
		binding := d.neighbors.Unique[mac]
		refreshed = binding.IP == newIP && binding.Interface == "lan-after"
		return lateFailure
	}
	draft := cfg.Clone()
	draft.LAN.Interface = "lan-after"
	err := d.Apply(applyEntryContext(t), draft)
	require.ErrorIs(t, err, lateFailure)
	require.True(t, refreshed, "Apply did not refresh neighbors before the late recovery failure")
	assert.Equal(t, previousNeighbors, d.neighbors, "late failure neighbors")
	assert.Equal(t, []string{"lan-after"}, topologyReads, "want only the draft snapshot")
	assert.False(t, d.planOn, "late failure did not restore the inactive previous state")
	assert.Nil(t, d.apply.rollbackPending, "late failure did not restore the inactive previous state")
	assert.Same(t, cfg, d.cfg, "late failure did not restore the inactive previous state")
	assert.Same(t, cfg, d.live.Load(), "late failure did not restore the inactive previous state")
	assert.Equal(t, "lan-before", d.Config().LAN.Interface, "late failure did not restore the inactive previous state")
	status := d.Status(t.Context())
	assert.False(t, status.Firewall, "late failure left interception active: %+v", status)
	assert.Empty(t, status.DNS, "late failure left interception active: %+v", status)
	assert.True(t, d.TProxyReadiness(t.Context()).StartupBlocked, "late failure left interception active: %+v", status)
	select {
	case <-activated:
		assert.Fail(t, "late failure released the blocked startup signal")
	default:
	}
	assert.Contains(t, lastAudit(t, d, "Configuration apply failed"), "interception remains inactive", "late failure audit lacks inactive state")
}
