package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
)

func TestNDMSWatchdogReconcilesAndRetainsOnlyAcceptedRouting(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	const (
		selectedMAC = "02:00:00:00:00:01"
		defaultMAC  = "02:00:00:00:00:02"
		unknownMAC  = "02:00:00:00:00:03"
		manualMAC   = "02:00:00:00:00:04"
		namedMAC    = "02:00:00:00:00:05"
		arp         = `IP address HW type Flags HW address Mask Device
192.0.2.1 0x1 0x2 ` + selectedMAC + ` * br0
192.0.2.2 0x1 0x2 ` + defaultMAC + ` * br0
192.0.2.3 0x1 0x2 ` + unknownMAC + ` * br0
192.0.2.4 0x1 0x2 ` + manualMAC + ` * br0
192.0.2.5 0x1 0x2 ` + namedMAC + ` * br0
`
	)
	cfg := quietConfig(t)
	cfg.LAN.Interface = "br0"
	cfg.Networks = []model.Network{{Name: "LAN", CIDR: "192.0.2.0/24", Mode: model.ModeFull, Target: model.TargetDirect}}
	// A row with an explicit mode is an override; a name-only row is identity.
	cfg.Clients = []model.Client{
		{Name: "Manual", MAC: "02-00-00-00-00-04", Mode: model.ModeFull, Target: model.TargetDirect},
		{Name: "Named", MAC: "02-00-00-00-00-05"},
	}
	cfg.NDMSPolicy = "Policy0"
	firewall := &watchdogRunner{}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), firewall)
	t.Cleanup(d.shutdown)
	require.NoError(t, os.WriteFile(d.opt.ARPPath, []byte(arp), 0o600))

	catalog := []NDMSPolicy{{ID: "Policy0", Name: "Selected"}, {ID: "Policy1", Name: "Other"}}
	snapshot := ndmsSnapshot{}
	reason := ndmsRead
	d.readNDMS = func(context.Context) (ndmsSnapshot, string) { return snapshot, reason }
	assertDevice := func(mac, source string, mode model.Mode, name ...string) {
		t.Helper()
		for _, dev := range d.Devices() {
			if dev.MAC == mac {
				require.Equal(t, source, dev.RoutingSource, "device %s: %+v", mac, dev)
				require.Equal(t, mode, dev.Mode, "device %s: %+v", mac, dev)
				if len(name) != 0 {
					require.Equal(t, name[0], dev.Client, "device %s: %+v", mac, dev)
				}
				return
			}
		}
		require.FailNowf(t, "device not found", "device %s not found", mac)
	}
	assertStatus := func(state, reason string) {
		t.Helper()
		status := d.NDMSPolicy()
		require.Equal(t, state, status.State, "status=%+v", status)
		require.Equal(t, reason, status.Reason, "status=%+v", status)
		require.NotNil(t, status.Policies, "status=%+v, want an array", status)
	}
	assertArtifacts := func(excluded ...string) {
		t.Helper()
		if len(excluded) == 0 {
			require.Empty(t, d.plan.Excluded, "firewall exclusions")
		} else {
			want := make([]netip.Addr, len(excluded))
			for i, addr := range excluded {
				want[i] = netip.MustParseAddr(addr)
			}
			require.Equal(t, want, d.plan.Excluded, "firewall exclusions")
		}
		for _, addr := range excluded {
			require.True(t, strings.Contains(firewall.restoreInput, "-s "+addr+" ") || strings.Contains(firewall.restoreInput, "-s "+addr+"/32 "),
				"firewall restore lacks excluded address %s", addr)
		}
	}
	assertSplit := func(addr string) {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(d.opt.RuleSetDir, "clients-split.json"))
		require.NoError(t, err, "split rule set for %s", addr)
		require.Contains(t, string(raw), `"`+addr+`/32"`, "split rule set for %s", addr)
	}

	// No positive evidence on startup or Apply, so ordinary subnet routing wins.
	d.watch(ctx)
	require.NoError(t, d.Apply(ctx, cfg))
	before, err := d.compileConfigLocked(d.cfg, d.topology, d.ndms.accepted)
	require.NoError(t, err)
	assertStatus("unavailable", ndmsRead)
	assertDevice(selectedMAC, "network", "")
	assertArtifacts()

	reason = ""
	snapshot = ndmsSnapshot{policies: catalog, hosts: map[string]string{selectedMAC: "Policy0", defaultMAC: "", manualMAC: "", namedMAC: "Policy0"}}
	d.watch(ctx) // unchanged ARP, selected routing now accepted
	assertStatus("ready", "")
	assertDevice(selectedMAC, "ndms", model.ModeSplit)
	after, err := d.compileConfigLocked(d.cfg, d.topology, d.ndms.accepted)
	require.NoError(t, err)
	require.Equal(t, before.SingBox, after.SingBox, "NDMS membership changed the engine configuration")
	assertDevice(defaultMAC, "ndms", model.ModeOff)
	assertDevice(unknownMAC, "network", "")
	assertDevice(manualMAC, "manual", model.ModeFull, "Manual")
	assertDevice(namedMAC, "ndms", model.ModeSplit, "Named")
	assertArtifacts("192.0.2.2")
	assertSplit("192.0.2.1")
	applies := firewall.applyCalls

	reason = ndmsFormat
	d.watch(ctx)
	assertStatus("stale", ndmsFormat)
	assertDevice(selectedMAC, "ndms", model.ModeSplit)
	assertArtifacts("192.0.2.2")
	require.Equal(t, applies, firewall.applyCalls, "malformed response reinstalled the firewall")
	reason = ""
	snapshot = ndmsSnapshot{policies: catalog[1:], hosts: map[string]string{selectedMAC: ""}}
	d.watch(ctx)
	assertStatus("stale", ndmsMissing)
	require.Equal(t, catalog[1:], d.NDMSPolicy().Policies, "current catalog should allow choosing a remaining policy")
	assertDevice(selectedMAC, "ndms", model.ModeSplit)
	assertArtifacts("192.0.2.2")

	snapshot = ndmsSnapshot{policies: catalog, hosts: map[string]string{selectedMAC: "", defaultMAC: "Policy0", manualMAC: "Policy0"}}
	blocked := filepath.Join(d.opt.RuleSetDir, "clients-split.json")
	blockRuleSetDestination(t, blocked)
	d.watch(ctx)
	assertStatus("stale", ndmsRead)
	assertDevice(selectedMAC, "ndms", model.ModeSplit)
	require.True(t, firewall.missing, "a partial publication must stay detached until the accepted plan is republished")
	require.Equal(t, applies, firewall.applyCalls, "a partial publication must stay detached until the accepted plan is republished")
	require.NoError(t, os.Remove(blocked))
	d.checkFirewallEvent(ctx, "netfilter_hook")
	assertSplit("192.0.2.1")
	assertArtifacts("192.0.2.2")
	assertDevice(selectedMAC, "ndms", model.ModeSplit)

	firewall.applyErr, firewall.applyErrAt = errors.New("synthetic firewall failure"), firewall.applyCalls+1
	d.watch(ctx)
	assertStatus("stale", ndmsRead)
	assertDevice(selectedMAC, "ndms", model.ModeSplit)
	require.True(t, firewall.missing, "failed NDMS firewall update did not detach the rejected plan")
	d.checkFirewallEvent(ctx, "netfilter_hook")
	assertSplit("192.0.2.1")
	assertArtifacts("192.0.2.2")

	d.watch(ctx)
	assertStatus("ready", "")
	assertDevice(selectedMAC, "ndms", model.ModeOff)
	assertDevice(defaultMAC, "ndms", model.ModeSplit)
	assertDevice(manualMAC, "manual", model.ModeFull, "Manual")
	assertDevice(namedMAC, "network", "", "Named")
	assertArtifacts("192.0.2.1")
	assertSplit("192.0.2.2")

	// Apply tries a different policy but its firewall transaction fails. The
	// previous config and accepted evidence must be restored together.
	draft := d.Config()
	draft.NDMSPolicy = "Policy1"
	firewall.applyErrAt = firewall.applyCalls + 1
	require.Error(t, d.Apply(ctx, draft), "expected draft apply to fail")
	require.Equal(t, "Policy0", d.Config().NDMSPolicy, "rejected draft replaced the applied policy")
	assertStatus("ready", "")
	assertDevice(defaultMAC, "ndms", model.ModeSplit)
	assertArtifacts("192.0.2.1")

	// A different selection during an outage cannot inherit Policy0's overlay;
	// the retained catalog keeps the selection usable.
	reason = ndmsRead
	d.watch(ctx)
	require.NoError(t, d.Apply(ctx, draft))
	assertStatus("stale", ndmsRead)
	assertDevice(defaultMAC, "network", "")
	assertArtifacts()
	applies = firewall.applyCalls
	d.watch(ctx)
	require.Equal(t, applies, firewall.applyCalls, "outage duplicated firewall work")
	draft = d.Config()
	draft.NDMSPolicy = ""
	require.NoError(t, d.Apply(ctx, draft))
	assertDevice(defaultMAC, "network", "")
	saved, err := configstore.Load(d.opt.ConfigPath)
	require.NoError(t, err)
	require.Empty(t, saved.NDMSPolicy, "NDMS runtime changes were persisted")
	require.Equal(t, cfg.Clients, saved.Clients, "NDMS runtime changes were persisted")
}

func TestNDMSProfilesReconcileMovesAndReuseRawHosts(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	const (
		firstMAC = "02:00:00:00:00:01"
		nextMAC  = "02:00:00:00:00:02"
		emptyMAC = "02:00:00:00:00:03"
		firstIP  = "192.0.2.1"
		nextIP   = "192.0.2.2"
		emptyIP  = "192.0.2.3"
		firstSet = "clients-profile-0.json"
		nextSet  = "clients-profile-1.json"
	)
	cfg := quietConfig(t)
	cfg.LAN.Interface = "br0"
	cfg.Networks = []model.Network{{Name: "LAN", CIDR: "192.0.2.0/24", Mode: model.ModeFull, Target: model.TargetDirect}}
	cfg.NDMSProfiles = []model.NDMSProfile{{ID: "Policy0"}, {ID: "Policy1"}, {ID: "Policy2"}}
	cfg.Connections = []model.Connection{{ID: "tunnel", Type: model.ConnLink, Link: linkA}}
	cfg.Groups = []model.Group{
		{Name: "First", Target: "tunnel", Entries: []string{"first.test"}, NDMSProfiles: []string{"Policy0"}},
		{Name: "Next", Target: model.TargetDirect, Entries: []string{"next.test"}, NDMSProfiles: []string{"Policy1"}},
	}
	firewall := &watchdogRunner{}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), firewall)
	t.Cleanup(d.shutdown)
	arp := "IP address HW type Flags HW address Mask Device\n" +
		firstIP + " 0x1 0x2 " + firstMAC + " * br0\n" +
		nextIP + " 0x1 0x2 " + nextMAC + " * br0\n" +
		emptyIP + " 0x1 0x2 " + emptyMAC + " * br0\n"
	require.NoError(t, os.WriteFile(d.opt.ARPPath, []byte(arp), 0o600))
	catalog := []NDMSPolicy{{ID: "Policy0"}, {ID: "Policy1"}, {ID: "Policy2"}, {ID: "Unmapped"}}
	snapshot := ndmsSnapshot{policies: catalog, hosts: map[string]string{firstMAC: "Policy0", nextMAC: "Policy1", emptyMAC: ""}}
	reason := ""
	polls := 0
	d.readNDMS = func(context.Context) (ndmsSnapshot, string) {
		polls++
		return snapshot, reason
	}
	watch := func() {
		t.Helper()
		before := polls
		d.watch(ctx)
		require.Equal(t, before+1, polls, "watch NDMS reads")
	}
	apply := func(draft *model.Config) {
		t.Helper()
		before := polls
		require.NoError(t, d.Apply(ctx, draft))
		require.Equal(t, before, polls, "Apply queried NDMS instead of using cached evidence")
	}
	assertClass := func(file, want, other string) {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(d.opt.RuleSetDir, file))
		require.NoError(t, err, "%s", file)
		require.Contains(t, string(raw), `"`+want+`/32"`, "%s", file)
		require.NotContains(t, string(raw), `"`+other+`/32"`, "%s", file)
	}
	assertExcluded := func(want ...string) {
		t.Helper()
		var got []string
		for _, addr := range d.plan.Excluded {
			got = append(got, addr.String())
		}
		require.Equal(t, want, got, "firewall exclusions")
	}
	coreConfig := func() []byte {
		t.Helper()
		out, err := d.compileConfigLocked(d.cfg, d.topology, d.ndms.accepted)
		require.NoError(t, err)
		return out.SingBox
	}

	watch()
	apply(cfg)
	assertClass(firstSet, firstIP, nextIP)
	assertClass(nextSet, nextIP, firstIP)
	assertExcluded(emptyIP)

	assertInheritanceAudit := func(state string) {
		t.Helper()
		page := d.Journal(journal.Audit).Find(journal.Query{Text: "NDMS subnet inheritance " + state}, nil)
		require.NotEmpty(t, page.Entries, "audit journal did not report NDMS subnet inheritance %s", state)
	}

	// Applying the preference must reproject the retained raw assignments
	// even when NDMS cannot currently be read.
	reason = ndmsRead
	watch()
	inherit := d.Config()
	inherit.NDMSInheritUnassigned = true
	apply(inherit)
	assertInheritanceAudit("enabled")
	assertExcluded()
	assertClass(firstSet, firstIP, nextIP)
	assertClass(nextSet, nextIP, firstIP)
	allDevices := d.Devices()
	require.True(t, slices.ContainsFunc(allDevices, func(dev Device) bool {
		return dev.MAC == emptyMAC && dev.RoutingSource == "network"
	}), "unassigned device did not inherit its network: %+v", allDevices)

	reason = ""
	snapshot.hosts = map[string]string{firstMAC: "Policy0", nextMAC: "Policy1", emptyMAC: "Policy2"}
	watch()
	assertExcluded(emptyIP) // Explicit profile without groups is still Off.
	snapshot.hosts = map[string]string{firstMAC: "Policy0", nextMAC: "Policy1", emptyMAC: "Unmapped"}
	watch()
	assertExcluded(emptyIP) // A policy outside KeenProxy's mappings is also Off.
	snapshot.hosts = map[string]string{firstMAC: "Policy0", nextMAC: "Policy1", emptyMAC: ""}
	watch()
	assertExcluded()
	require.Equal(t, "ready", d.NDMSPolicy().State, "unassigned host left NDMS stale")
	inherit = d.Config()
	inherit.NDMSInheritUnassigned = false
	apply(inherit)
	assertInheritanceAudit("disabled")
	assertExcluded(emptyIP)

	beforeMove := coreConfig()
	snapshot.hosts = map[string]string{firstMAC: "Policy1", nextMAC: "Policy0", emptyMAC: ""}
	watch() // Both devices stay Split, but must pick up the other profile's groups.
	assertClass(firstSet, nextIP, firstIP)
	assertClass(nextSet, firstIP, nextIP)
	require.Equal(t, beforeMove, coreConfig(), "runtime profile changes rewrote the engine configuration")

	applies := firewall.applyCalls
	snapshot.hosts = map[string]string{firstMAC: "Policy1", nextMAC: "Policy0", emptyMAC: "Policy2"}
	watch() // Default and an unassigned profile both mean Off.
	assertExcluded(emptyIP)
	snapshot = ndmsSnapshot{policies: catalog[:1], hosts: map[string]string{firstMAC: "Policy0"}}
	watch()
	status := d.NDMSPolicy()
	require.Equal(t, "stale", status.State, "partial catalog status = %+v", status)
	require.Equal(t, ndmsMissing, status.Reason, "partial catalog status = %+v", status)
	require.Equal(t, catalog[:1], status.Policies, "partial catalog status = %+v", status)
	assertClass(firstSet, nextIP, firstIP)
	assertClass(nextSet, firstIP, nextIP)
	assertExcluded(emptyIP)
	require.Equal(t, applies, firewall.applyCalls, "unchanged or rejected projection reinstalled the firewall")

	draft := d.Config()
	draft.Groups[0].NDMSProfiles, draft.Groups[1].NDMSProfiles = draft.Groups[1].NDMSProfiles, draft.Groups[0].NDMSProfiles
	listener := d.dns
	apply(draft)
	require.NotNil(t, listener, "changing only NDMS group assignments restarted the DNS listener")
	require.Same(t, listener, d.dns, "changing only NDMS group assignments restarted the DNS listener")
	assertClass(firstSet, nextIP, firstIP)
	assertClass(nextSet, firstIP, nextIP)
	require.NotEqual(t, beforeMove, coreConfig(), "stale discovery prevented the new group assignments from compiling")

	reason = ndmsRead
	watch()
	draft = d.Config()
	slices.Reverse(draft.NDMSProfiles)
	draft.Groups[1].NDMSProfiles = []string{"Policy2"}
	firewall.applyErr, firewall.applyErrAt = errors.New("synthetic firewall failure"), firewall.applyCalls+1
	require.Error(t, d.Apply(ctx, draft), "expected scoped draft apply to fail")
	assertClass(firstSet, nextIP, firstIP)
	assertClass(nextSet, firstIP, nextIP)
	assertExcluded(emptyIP)
	require.Equal(t, cfg.NDMSProfiles, d.Config().NDMSProfiles, "rejected draft replaced the original profile order")

	apply(draft)
	assertClass(firstSet, emptyIP, nextIP)
	assertClass(nextSet, firstIP, nextIP)
	assertExcluded(nextIP)
	status = d.NDMSPolicy()
	require.Equal(t, "stale", status.State, "read failure status = %+v", status)
	require.Equal(t, ndmsRead, status.Reason, "read failure status = %+v", status)
	devices := d.Devices()
	require.Len(t, devices, 3, "expected three devices, got %+v", devices)
	for _, dev := range devices {
		want := model.ModeSplit
		if dev.MAC == nextMAC {
			want = model.ModeOff
		}
		require.Equal(t, "ndms", dev.RoutingSource, "device %s", dev.MAC)
		require.Equal(t, want, dev.Mode, "device %s", dev.MAC)
	}

	draft = d.Config()
	draft.Groups[0].NDMSProfiles, draft.Groups[1].NDMSProfiles = nil, nil
	apply(draft)
	assertExcluded(firstIP, nextIP, emptyIP)
}

// TestNDMSValidCatalogWithoutAcceptedOverlay checks that a missing selected
// policy keeps the catalog usable instead of reporting the whole selection as
// unavailable when no overlay was ever accepted.
func TestNDMSValidCatalogWithoutAcceptedOverlay(t *testing.T) {
	cfg := quietConfig(t)
	cfg.NDMSPolicy = "Gone"
	d := newMemoryDaemon(t, "", nil)
	t.Cleanup(d.shutdown)
	d.cfg = cfg
	d.ndms.observe(ndmsSnapshot{
		policies: []NDMSPolicy{{ID: "Policy1", Name: "Other"}},
		hosts:    map[string]string{"02:00:00:00:00:01": "Policy1"},
	}, "")
	status := d.NDMSPolicy()
	require.Equal(t, "stale", status.State, "status = %+v", status)
	require.Equal(t, ndmsMissing, status.Reason, "status = %+v", status)
	require.Equal(t, []NDMSPolicy{{ID: "Policy1", Name: "Other"}}, status.Policies, "catalog")
	got, changed := d.ndms.candidate(cfg)
	require.Empty(t, got.profiles, "a missing selection must not inherit another overlay: %+v", got)
	require.False(t, changed, "a missing selection must not inherit another overlay: %+v", got)
}

// TestDevicesPinnedIdentityKeepsNDMSPolicyOnAmbiguousBindings checks that
// Devices reports the same learned-MAC safety the compiler applies: a pinned
// identity row keeps the NDMS policy, an unpinned learned one falls back.
func TestDevicesPinnedIdentityKeepsNDMSPolicyOnAmbiguousBindings(t *testing.T) {
	const arp = `IP address HW type Flags HW address Mask Device
192.0.2.10 0x1 0x2 02:00:00:00:00:01 * br0
192.0.2.10 0x1 0x2 02:00:00:00:00:02 * br1
192.0.2.20 0x1 0x2 02:00:00:00:00:03 * br0
192.0.2.20 0x1 0x2 02:00:00:00:00:03 * br1
`
	cfg := &model.Config{
		LAN:        model.LAN{Interface: "br0", AdditionalInterfaces: []string{"br1"}},
		NDMSPolicy: "Policy0",
		Clients: []model.Client{
			{Name: "Pinned", MAC: "02:00:00:00:00:01", IP: "192.0.2.10"},
			{Name: "Named", MAC: "02:00:00:00:00:03"},
		},
	}
	cfg.Defaults()
	d := newMemoryDaemon(t, "", nil)
	t.Cleanup(d.shutdown)
	d.cfg = cfg
	d.neighbors = devices.ParseARP(strings.NewReader(arp), cfg.LAN.IngressInterfaces(), true)
	d.ndms.accepted = ndmsRouting{profiles: map[string]bool{"Policy0": true}, members: map[string]string{
		"02:00:00:00:00:01": "Policy0",
		"02:00:00:00:00:02": "Policy0",
		"02:00:00:00:00:03": "Policy0",
	}}
	got := map[string]Device{}
	for _, dev := range d.Devices() {
		got[dev.MAC] = dev
	}
	pinned := got["02:00:00:00:00:01"]
	require.Equal(t, "ndms", pinned.RoutingSource, "pinned identity should keep NDMS Split despite the conflict: %+v", pinned)
	require.Equal(t, model.ModeSplit, pinned.Mode, "pinned identity should keep NDMS Split despite the conflict: %+v", pinned)
	require.Equal(t, "Pinned", pinned.Client, "pinned identity should keep NDMS Split despite the conflict: %+v", pinned)
	learned := got["02:00:00:00:00:02"]
	require.Equal(t, "network", learned.RoutingSource, "learned NDMS Split must stay suppressed on a conflict: %+v", learned)
	require.Equal(t, model.ModeInherit, learned.Mode, "learned NDMS Split must stay suppressed on a conflict: %+v", learned)
	named := got["02:00:00:00:00:03"]
	require.Equal(t, "ndms", named.RoutingSource, "named identity should follow NDMS: %+v", named)
	require.Equal(t, model.ModeSplit, named.Mode, "named identity should follow NDMS: %+v", named)
	require.Equal(t, "Named", named.Client, "named identity should follow NDMS: %+v", named)
}

// TestDevicesProjectPinnedNDMSPolicyWithoutNeighbor guards the panel contract:
// the compiler applies the accepted overlay to a pinned address without ARP, so
// Devices must report that policy too. The projection is explicitly offline and
// must not duplicate an observed row or invent a discovered hostname.
func TestDevicesProjectPinnedNDMSPolicyWithoutNeighbor(t *testing.T) {
	const (
		splitMAC   = "02:00:00:00:00:01"
		offMAC     = "02:00:00:00:00:02"
		seenMAC    = "02:00:00:00:00:03"
		manualMAC  = "02:00:00:00:00:04"
		unknownMAC = "02:00:00:00:00:05"
		seenIP     = "192.0.2.30"
	)
	arp := "IP address HW type Flags HW address Mask Device\n" +
		seenIP + " 0x1 0x2 " + seenMAC + " * br0\n"
	cfg := &model.Config{
		LAN:        model.LAN{Interface: "br0"},
		NDMSPolicy: "Policy0",
		Clients: []model.Client{
			{Name: "Split", MAC: splitMAC, IP: "192.0.2.10"},
			{Name: "Off", MAC: offMAC, IP: "192.0.2.11"},
			{Name: "Seen", MAC: seenMAC, IP: seenIP},
			{Name: "Manual", MAC: manualMAC, IP: "192.0.2.12", Mode: model.ModeFull, Target: model.TargetDirect},
			{Name: "Unknown", MAC: unknownMAC, IP: "192.0.2.13"},
		},
	}
	cfg.Defaults()
	d := newMemoryDaemon(t, "", nil)
	t.Cleanup(d.shutdown)
	d.cfg = cfg
	d.neighbors = devices.ParseARP(strings.NewReader(arp), cfg.LAN.IngressInterfaces(), false)
	d.ndms.accepted = ndmsRouting{profiles: map[string]bool{"Policy0": true}, members: map[string]string{
		splitMAC:  "Policy0",
		offMAC:    "",
		seenMAC:   "Policy0",
		manualMAC: "Policy0",
	}}

	got := map[string][]Device{}
	for _, dev := range d.Devices() {
		got[dev.MAC] = append(got[dev.MAC], dev)
	}
	for _, mac := range []string{splitMAC, offMAC, seenMAC} {
		require.Len(t, got[mac], 1, "%s rows = %+v", mac, got[mac])
	}
	split := got[splitMAC][0]
	require.Equal(t, "192.0.2.10", split.IP, "pinned Split projection = %+v", split)
	require.Equal(t, "Split", split.Client, "pinned Split projection = %+v", split)
	require.Equal(t, model.ModeSplit, split.Mode, "pinned Split projection = %+v", split)
	require.Equal(t, "ndms", split.RoutingSource, "pinned Split projection = %+v", split)
	require.NotNil(t, split.Online, "pinned Split projection = %+v", split)
	require.False(t, *split.Online, "pinned Split projection = %+v", split)
	require.Empty(t, split.Hostname, "pinned Split projection = %+v", split)
	raw, err := json.Marshal(split)
	require.NoError(t, err)
	require.Contains(t, string(raw), `"online":false`, "pinned projection JSON")
	require.Contains(t, string(raw), `"ip":"192.0.2.10"`, "pinned projection JSON")
	off := got[offMAC][0]
	require.Equal(t, "192.0.2.11", off.IP, "pinned Off projection = %+v", off)
	require.Equal(t, model.ModeOff, off.Mode, "pinned Off projection = %+v", off)
	require.Equal(t, "ndms", off.RoutingSource, "pinned Off projection = %+v", off)
	require.NotNil(t, off.Online, "pinned Off projection = %+v", off)
	require.False(t, *off.Online, "pinned Off projection = %+v", off)
	seen := got[seenMAC][0]
	require.Nil(t, seen.Online, "observed row must keep discovery semantics: %+v", seen)
	require.Equal(t, seenIP, seen.IP, "observed row must keep discovery semantics: %+v", seen)
	require.Equal(t, model.ModeSplit, seen.Mode, "observed row must keep discovery semantics: %+v", seen)
	require.Equal(t, "ndms", seen.RoutingSource, "observed row must keep discovery semantics: %+v", seen)
	raw, err = json.Marshal(seen)
	require.NoError(t, err)
	require.NotContains(t, string(raw), `"online"`, "observed row must omit online")
	require.NotContains(t, got, manualMAC, "explicit override must not gain a synthetic row")
	require.NotContains(t, got, unknownMAC, "MAC outside the accepted overlay must not gain a synthetic row")
}
