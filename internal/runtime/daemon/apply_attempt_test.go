package daemon

import (
	"errors"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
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
	if err := d.Apply(RestrictPanelAccess(applyEntryContext(t)), draft); !errors.Is(err, ErrPanelAccess) {
		t.Fatalf("restricted Apply returned %v, want %v", err, ErrPanelAccess)
	}
	if len(draft.Subscriptions) != 1 {
		t.Fatalf("denied Apply changed draft subscriptions: %+v", draft.Subscriptions)
	}
	sub := draft.Subscriptions[0]
	if sub.URL != newURL || sub.Selected != "member" || sub.SelectionRequired ||
		!slices.Equal(sub.ManualBackups, []string{"next-backup"}) ||
		len(draft.Connections) != 1 || draft.Connections[0].Subscription != "feed" {
		t.Fatalf("denied Apply normalized the caller draft: subscription=%+v connections=%+v", sub, draft.Connections)
	}
	if reads != 0 {
		t.Errorf("denied Apply reached topology preflight %d times", reads)
	}
	expectApplyEntryRejection(t, d, ErrPanelAccess.Error())
	if live := d.Config(); live == nil || live.Revision != "fixture:1" ||
		len(live.Subscriptions) != 1 || live.Subscriptions[0].URL != oldURL {
		t.Errorf("denied Apply changed the committed configuration: %+v", live)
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
	if err := os.WriteFile(d.opt.ARPPath,
		[]byte("IP address HW type Flags HW address Mask Device\n198.51.100.20 0x1 0x2 "+mac+" * lan-after\n"), 0o600); err != nil {
		t.Fatal(err)
	}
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
	if !errors.Is(err, lateFailure) {
		t.Fatalf("late recovery failure = %v, want %v", err, lateFailure)
	}
	if !refreshed {
		t.Fatal("Apply did not refresh neighbors before the late recovery failure")
	}
	if !reflect.DeepEqual(d.neighbors, previousNeighbors) {
		t.Errorf("late failure neighbors = %+v, want previous %+v", d.neighbors, previousNeighbors)
	}
	if !slices.Equal(topologyReads, []string{"lan-after"}) {
		t.Errorf("topology reads = %v, want only the draft snapshot", topologyReads)
	}
	if d.planOn || d.apply.rollbackPending != nil || d.cfg != cfg || d.live.Load() != cfg ||
		d.Config().LAN.Interface != "lan-before" {
		t.Errorf("late failure did not restore the inactive previous state: config=%q planOn=%t rollbackPending=%v",
			d.Config().LAN.Interface, d.planOn, d.apply.rollbackPending)
	}
	status := d.Status(t.Context())
	if status.Firewall || status.DNS != "" || !d.TProxyReadiness(t.Context()).StartupBlocked {
		t.Errorf("late failure left interception active: %+v blocked=%t",
			status, d.TProxyReadiness(t.Context()).StartupBlocked)
	}
	select {
	case <-activated:
		t.Error("late failure released the blocked startup signal")
	default:
	}
	if details := lastAudit(t, d, "Configuration apply failed"); !strings.Contains(details, "interception remains inactive") {
		t.Errorf("late failure audit lacks inactive state: %q", details)
	}
}
