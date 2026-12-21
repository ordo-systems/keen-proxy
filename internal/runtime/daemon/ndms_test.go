package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

func TestNDMSCandidateProjection(t *testing.T) {
	const (
		first      = "02:00:00:00:00:01"
		off        = "02:00:00:00:00:02"
		unassigned = "02:00:00:00:00:03"
		foreign    = "02:00:00:00:00:04"
	)
	catalog := []NDMSPolicy{{ID: "reserve"}, {ID: "foreign"}, {ID: "split"}, {ID: "off"}}
	accepted := ndmsRouting{
		profiles: map[string]bool{"split": true, "off": false, "reserve": false},
		hosts:    map[string]string{first: "split", off: "off", unassigned: "", foreign: "foreign"},
		members:  map[string]string{first: "split", off: "", unassigned: "", foreign: ""},
	}
	latestHosts := map[string]string{first: "split", off: "reserve", unassigned: "", foreign: "foreign"}
	for _, tc := range []struct {
		name                                 string
		arrange                              func(*ndmsState, *model.Config)
		want                                 ndmsRouting
		changed                              bool
		profilesFrom, hostsFrom, membersFrom string
		status, reason                       string
	}{
		{
			name:    "unconfigured ignores cached state",
			arrange: func(_ *ndmsState, cfg *model.Config) { cfg.NDMSProfiles = nil },
			status:  "ready",
		},
		{
			name: "unavailable platform without an overlay",
			arrange: func(s *ndmsState, _ *model.Config) {
				s.latest, s.accepted = ndmsSnapshot{}, ndmsRouting{}
			},
			status: "unsupported", reason: "platform",
		},
		{
			name:    "first complete snapshot",
			arrange: func(s *ndmsState, _ *model.Config) { s.accepted = ndmsRouting{} },
			want:    ndmsRouting{profiles: accepted.profiles, hosts: latestHosts, members: accepted.members},
			changed: true, hostsFrom: "latest",
			status: "stale", reason: "read",
		},
		{
			name: "legacy selection still participates",
			arrange: func(s *ndmsState, cfg *model.Config) {
				s.accepted = ndmsRouting{}
				cfg.NDMSProfiles, cfg.NDMSPolicy, cfg.Groups = nil, "split", nil
			},
			want:    ndmsRouting{profiles: map[string]bool{"split": true}, hosts: latestHosts, members: accepted.members},
			changed: true, hostsFrom: "latest",
			status: "stale", reason: "read",
		},
		{
			name:    "complete empty host table drops old members",
			arrange: func(s *ndmsState, _ *model.Config) { s.latest.hosts = nil },
			want:    ndmsRouting{profiles: accepted.profiles, members: map[string]string{}},
			changed: true, profilesFrom: "accepted",
			status: "stale", reason: "read",
		},
		{
			name:         "reordered profiles preserve projection and refresh raw Off assignments",
			arrange:      func(_ *ndmsState, cfg *model.Config) { slices.Reverse(cfg.NDMSProfiles) },
			want:         ndmsRouting{profiles: accepted.profiles, hosts: latestHosts, members: accepted.members},
			profilesFrom: "accepted", hostsFrom: "latest", membersFrom: "accepted",
			status: "ready",
		},
		{
			name: "host moves while configured profiles stay the same",
			arrange: func(s *ndmsState, _ *model.Config) {
				s.latest.hosts[first] = "off"
			},
			want: ndmsRouting{
				profiles: accepted.profiles,
				hosts:    map[string]string{first: "off", off: "reserve", unassigned: "", foreign: "foreign"},
				members:  map[string]string{first: "", off: "", unassigned: "", foreign: ""},
			},
			changed: true, profilesFrom: "accepted", hostsFrom: "latest",
			status: "stale", reason: "read",
		},
		{
			name:    "newly enabled profile uses the complete snapshot",
			arrange: func(_ *ndmsState, cfg *model.Config) { cfg.NDMSProfiles[2].AllGroups = true },
			want: ndmsRouting{
				profiles: map[string]bool{"split": true, "off": false, "reserve": true},
				hosts:    latestHosts,
				members:  map[string]string{first: "split", off: "reserve", unassigned: "", foreign: ""},
			},
			changed: true, hostsFrom: "latest",
			status: "ready",
		},
		{
			name:    "failed poll with no projection change retains the accepted overlay",
			arrange: func(s *ndmsState, _ *model.Config) { s.reason = "read" },
			want:    accepted, profilesFrom: "accepted", hostsFrom: "accepted", membersFrom: "accepted",
			status: "stale", reason: "read",
		},
		{
			name: "missing catalog entry reprojects the accepted assignments for the same IDs",
			arrange: func(s *ndmsState, cfg *model.Config) {
				s.latest.policies = s.latest.policies[:3]
				cfg.NDMSProfiles[1].AllGroups = true
			},
			want: ndmsRouting{
				profiles: map[string]bool{"split": true, "off": true, "reserve": false},
				hosts:    accepted.hosts,
				members:  map[string]string{first: "split", off: "off", unassigned: "", foreign: ""},
			},
			changed: true, hostsFrom: "accepted",
			status: "stale", reason: "policy_missing",
		},
		{
			name: "failed poll reprojects inheritance without dropping explicitly unmapped hosts",
			arrange: func(s *ndmsState, cfg *model.Config) {
				s.reason = "read"
				cfg.NDMSInheritUnassigned = true
			},
			want: ndmsRouting{
				profiles: accepted.profiles, hosts: accepted.hosts, inheritUnassigned: true,
				members: map[string]string{first: "split", off: "", foreign: ""},
			},
			changed: true, hostsFrom: "accepted",
			status: "stale", reason: "read",
		},
		{
			name: "failed poll cannot reuse an overlay for different IDs",
			arrange: func(s *ndmsState, cfg *model.Config) {
				s.reason = "read"
				cfg.NDMSProfiles[1].ID = "other"
			},
			status: "stale", reason: "read",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &model.Config{
				NDMSProfiles: []model.NDMSProfile{{ID: "split"}, {ID: "off"}, {ID: "reserve"}},
				Groups:       []model.Group{{Disabled: true, NDMSProfiles: []string{"split"}}},
			}
			d := &Daemon{
				cfg: cfg,
				deviceRuntime: deviceRuntime{
					ndms: ndmsState{
						accepted: ndmsRouting{
							profiles: maps.Clone(accepted.profiles), hosts: maps.Clone(accepted.hosts), members: maps.Clone(accepted.members),
						},
						latest: ndmsSnapshot{policies: slices.Clone(catalog), hosts: maps.Clone(latestHosts)},
					},
				},
			}
			tc.arrange(&d.ndms, cfg)
			before := ndmsState{
				reason: d.ndms.reason,
				accepted: ndmsRouting{
					profiles:          maps.Clone(d.ndms.accepted.profiles),
					hosts:             maps.Clone(d.ndms.accepted.hosts),
					members:           maps.Clone(d.ndms.accepted.members),
					inheritUnassigned: d.ndms.accepted.inheritUnassigned,
				},
				latest: ndmsSnapshot{policies: slices.Clone(d.ndms.latest.policies), hosts: maps.Clone(d.ndms.latest.hosts)},
			}
			profileOrder := slices.Clone(cfg.NDMSProfiles)
			d.mu.Lock()
			got, changed := d.runtimeNDMSCandidateLocked(cfg)
			d.mu.Unlock()
			require.Equal(t, tc.changed, changed, "candidate changed")
			require.Equal(t, tc.want, got, "candidate")
			require.Equal(t, before, d.ndms, "candidate modified cached state before Apply")
			require.Equal(t, profileOrder, cfg.NDMSProfiles, "candidate modified configured profile order before Apply")
			wantStatus := NDMSPolicyStatus{State: tc.status, Reason: tc.reason, Policies: before.latest.policies}
			if wantStatus.Policies == nil {
				wantStatus.Policies = []NDMSPolicy{}
			}
			assert.Equal(t, wantStatus, d.NDMSPolicy(), "policy status")
			assertNDMSCandidateMapSource(t, "profiles", got.profiles, d.ndms.accepted.profiles, nil, true, tc.profilesFrom)
			assertNDMSCandidateMapSource(t, "hosts", got.hosts, d.ndms.accepted.hosts, d.ndms.latest.hosts, "probe", tc.hostsFrom)
			assertNDMSCandidateMapSource(t, "members", got.members, d.ndms.accepted.members, nil, "probe", tc.membersFrom)
		})
	}
}

// Probe sharing only after checking the synthetic snapshots for unwanted changes.
func assertNDMSCandidateMapSource[V comparable](t *testing.T, name string, got, accepted, latest map[string]V, value V, want string) {
	t.Helper()
	const probe = "02:00:00:00:00:09"
	if got != nil {
		got[probe] = value
		defer delete(got, probe)
	}
	_, sharesAccepted := accepted[probe]
	_, sharesLatest := latest[probe]
	assert.Equal(t, want == "accepted", sharesAccepted, "%s shares accepted (want %q)", name, want)
	assert.Equal(t, want == "latest", sharesLatest, "%s shares latest (want %q)", name, want)
}

func TestNDMSObjectFieldsAndAcceptance(t *testing.T) {
	for _, tt := range []struct {
		name   string
		body   string
		fields map[string]json.RawMessage
		ok     bool
	}{
		{
			name: "single object preserves raw fields and decoded keys",
			body: " \n" + `{"Name":"\u0041","\u006eame":{"n": 1.20e+03},"items":[1, null],"nothing":null,"":false}` + "\t",
			fields: map[string]json.RawMessage{
				"Name":    json.RawMessage(`"\u0041"`),
				"name":    json.RawMessage(`{"n": 1.20e+03}`),
				"items":   json.RawMessage(`[1, null]`),
				"nothing": json.RawMessage(`null`),
				"":        json.RawMessage(`false`),
			},
			ok: true,
		},
		{name: "empty object", body: `{}`, fields: map[string]json.RawMessage{}, ok: true},
		{
			name: "second JSON value",
			body: `{"label":"first","value":[1, 2]} {"label":"second"}`,
			fields: map[string]json.RawMessage{
				"label": json.RawMessage(`"first"`),
				"value": json.RawMessage(`[1, 2]`),
			},
		},
		{
			name:   "trailing invalid token",
			body:   `{"count":3} tail`,
			fields: map[string]json.RawMessage{"count": json.RawMessage(`3`)},
		},
		{name: "non-object", body: `[]`},
		{name: "missing value", body: `{"item":`},
		{name: "missing closing brace", body: `{"item":1`},
		{name: "mismatched closing delimiter", body: `{]`},
		{name: "duplicate decoded key after null", body: `{"item":null,"\u0069tem":false}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fields, ok := ndmsObject([]byte(tt.body))
			assert.Equal(t, tt.ok, ok, "accepted")
			assert.Equal(t, tt.fields, fields, "fields")
		})
	}
}

func TestNDMSPolicyCachedStatus(t *testing.T) {
	const mac = "02:00:00:00:00:01"
	configured := &model.Config{NDMSProfiles: []model.NDMSProfile{{ID: "selected", AllGroups: true}}}
	catalog := []NDMSPolicy{{ID: "other", Name: "Other"}, {ID: "selected", Name: "Selected"}}
	empty := []NDMSPolicy{}
	selected := ndmsRouting{
		profiles: map[string]bool{"selected": true},
		hosts:    map[string]string{mac: "selected"},
		members:  map[string]string{mac: "selected"},
	}

	for _, tt := range []struct {
		name     string
		cfg      *model.Config
		policies []NDMSPolicy
		reason   string
		accepted ndmsRouting
		blocked  bool
		want     NDMSPolicyStatus
	}{
		{name: "no_observation", want: NDMSPolicyStatus{State: "unsupported", Policies: empty, Reason: "platform"}},
		{name: "failure_before_first_catalog", reason: "access", want: NDMSPolicyStatus{State: "unavailable", Policies: empty, Reason: "access"}},
		{name: "empty_catalog_after_failure", policies: empty, reason: "access", want: NDMSPolicyStatus{State: "stale", Policies: empty, Reason: "access"}},
		{name: "catalog_without_selection", policies: catalog, want: NDMSPolicyStatus{State: "ready", Policies: catalog}},
		{name: "pending_selection", cfg: configured, policies: catalog, want: NDMSPolicyStatus{State: "stale", Policies: catalog, Reason: "read"}},
		{name: "matching_overlay", cfg: configured, policies: catalog, accepted: selected, want: NDMSPolicyStatus{State: "ready", Policies: catalog}},
		{name: "blocked_startup_ignores_pending_selection", cfg: configured, policies: catalog, blocked: true, want: NDMSPolicyStatus{State: "ready", Policies: catalog}},
		{name: "blocked_startup_preserves_read_failure", cfg: configured, policies: catalog, reason: "format", blocked: true, want: NDMSPolicyStatus{State: "stale", Policies: catalog, Reason: "format"}},
		{name: "missing_policy", cfg: configured, policies: catalog[:1], want: NDMSPolicyStatus{State: "stale", Policies: catalog[:1], Reason: "policy_missing"}},
		{name: "failure_precedes_missing_policy", cfg: configured, policies: catalog[:1], reason: "access", want: NDMSPolicyStatus{State: "stale", Policies: catalog[:1], Reason: "access"}},
		{name: "platform_overrides_previous_catalog", cfg: configured, policies: catalog, reason: "platform", want: NDMSPolicyStatus{State: "unsupported", Policies: catalog, Reason: "platform"}},
		{name: "platform_keeps_matching_overlay_selectable", cfg: configured, accepted: selected, want: NDMSPolicyStatus{State: "stale", Policies: empty, Reason: "platform"}},
		{name: "read_failure_keeps_matching_overlay_selectable", cfg: configured, reason: "read", accepted: selected, want: NDMSPolicyStatus{State: "stale", Policies: empty, Reason: "read"}},
		{name: "changed_selection_rejects_old_overlay", cfg: &model.Config{NDMSPolicy: "other"}, accepted: selected, want: NDMSPolicyStatus{State: "unsupported", Policies: empty, Reason: "platform"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := &Daemon{
				cfg: tt.cfg,
				deviceRuntime: deviceRuntime{
					ndms: ndmsState{
						latest: ndmsSnapshot{policies: slices.Clone(tt.policies), hosts: map[string]string{mac: "selected"}},
						reason: tt.reason,
						accepted: ndmsRouting{
							profiles: maps.Clone(tt.accepted.profiles),
							hosts:    maps.Clone(tt.accepted.hosts),
							members:  maps.Clone(tt.accepted.members),
						},
					},
				},
				daemonHooks: daemonHooks{
					readNDMS: func(context.Context) (ndmsSnapshot, string) {
						require.FailNow(t, "reading cached status must not poll")
						return ndmsSnapshot{}, ""
					},
				},
			}
			if tt.blocked {
				d.apply.startupBlocked = make(chan struct{})
			}

			got := d.NDMSPolicy()
			require.Equal(t, tt.want, got, "cached status (including a non-nil policy list)")
			if len(got.Policies) > 0 {
				got.Policies[0] = NDMSPolicy{ID: "caller-write"}
				assert.Equal(t, tt.want, d.NDMSPolicy(), "caller mutation changed cached status")
			}
			assert.Equal(t, tt.policies, d.ndms.latest.policies, "status read changed cached policies")
			assert.Equal(t, map[string]string{mac: "selected"}, d.ndms.latest.hosts, "status read changed cached hosts")
			assert.Equal(t, tt.reason, d.ndms.reason, "status read changed cached reason")
			assert.Equal(t, tt.accepted, d.ndms.accepted, "status read changed cached accepted overlay")
		})
	}

	t.Run("concurrent_cache_publication", func(t *testing.T) {
		ready := ndmsState{latest: ndmsSnapshot{policies: slices.Clone(catalog)}}
		stale := ndmsState{accepted: selected, reason: "access"}
		d := &Daemon{deviceRuntime: deviceRuntime{ndms: ready}}
		start, done := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(done)
			<-start
			for range 128 {
				d.mu.Lock()
				d.cfg, d.ndms = configured, stale
				d.mu.Unlock()
				d.mu.Lock()
				d.cfg, d.ndms = nil, ready
				d.mu.Unlock()
			}
		}()
		close(start)
		defer func() { <-done }()

		wantReady := NDMSPolicyStatus{State: "ready", Policies: catalog}
		wantStale := NDMSPolicyStatus{State: "stale", Policies: empty, Reason: "access"}
		for range 128 {
			got := d.NDMSPolicy()
			require.Contains(t, []NDMSPolicyStatus{wantReady, wantStale}, got, "observed a status from neither published snapshot")
		}
	})
}

const ndmsFixtureURL = "http://ndms.invalid/rci/show/example"

type ndmsFixtureTransport func(*http.Request) (*http.Response, error)

func (f ndmsFixtureTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

// ndmsFixtureBody records consumption and ownership at the HTTP boundary.
type ndmsFixtureBody struct {
	reader   io.Reader
	closeErr error
	reads    int
	bytes    int
	closes   int
}

func (b *ndmsFixtureBody) Read(p []byte) (int, error) {
	b.reads++
	n, err := b.reader.Read(p)
	b.bytes += n
	return n, err
}

func (b *ndmsFixtureBody) Close() error {
	b.closes++
	return b.closeErr
}

type ndmsFixtureReadFunc func([]byte) (int, error)

func (f ndmsFixtureReadFunc) Read(p []byte) (int, error) { return f(p) }

func assertNDMSObjectResult(t *testing.T, object map[string]json.RawMessage, reason string, want map[string]json.RawMessage, wantReason string) {
	t.Helper()
	assert.Equal(t, wantReason, reason)
	assert.Equal(t, want, object)
}

func readNDMSFixture(t *testing.T, ctx context.Context, status int, length int64, body *ndmsFixtureBody) (map[string]json.RawMessage, string) {
	t.Helper()
	client := &http.Client{Transport: ndmsFixtureTransport(func(req *http.Request) (*http.Response, error) {
		assert.Equal(t, http.MethodGet, req.Method)
		assert.Equal(t, ndmsFixtureURL, req.URL.String())
		assert.Nil(t, req.Body)
		return &http.Response{
			StatusCode:    status,
			Status:        "synthetic-status-detail",
			ContentLength: length,
			Body:          body,
		}, nil
	})}
	object, reason := readNDMSObject(ctx, client, ndmsFixtureURL)
	assert.Equal(t, 1, body.closes, "response body close count")
	return object, reason
}

func TestReadNDMSObjectStatus(t *testing.T) {
	for _, tt := range []struct {
		status int
		reason string
	}{
		{201, "api"}, {204, "api"}, {302, "api"}, {400, "api"},
		{401, "access"}, {403, "access"}, {404, "api"}, {499, "api"},
		{500, "read"}, {501, "api"}, {502, "read"}, {600, "read"},
	} {
		t.Run(strconv.Itoa(tt.status), func(t *testing.T) {
			body := &ndmsFixtureBody{reader: strings.NewReader(`{"detail":"synthetic-body-detail"}`)}
			// Status takes precedence over both the advertised size and body.
			object, reason := readNDMSFixture(t, context.Background(), tt.status, 1048577, body)
			assertNDMSObjectResult(t, object, reason, nil, tt.reason)
			assert.Zero(t, body.reads, "non-OK response body should not be read")
		})
	}
}

func TestReadNDMSObjectDecoding(t *testing.T) {
	for _, tt := range []struct {
		name, body, reason string
		want               map[string]json.RawMessage
	}{
		{name: "object", body: " \n{\"item\": {\"nested\": true},\"empty\":null}\t",
			want: map[string]json.RawMessage{"item": json.RawMessage(`{"nested": true}`), "empty": json.RawMessage("null")}},
		{name: "empty object", body: `{}`, want: map[string]json.RawMessage{}},
		{name: "empty response", reason: "format"},
		{name: "array", body: `[]`, reason: "format"},
		{name: "null", body: `null`, reason: "format"},
		{name: "truncated", body: `{"item":`, reason: "format"},
		{name: "invalid UTF-8", body: "{\"item\":\"\xff\"}", reason: "format"},
		{name: "duplicate field", body: `{"item":null,"\u0069tem":false}`, reason: "format"},
		{name: "trailing JSON", body: `{} {}`, reason: "format"},
		{name: "status error", body: `{"status":[{"status":"error","message":"synthetic-envelope-detail"}]}`, reason: "api"},
		{name: "status warning", body: `{"status":[{"status":"warning"}]}`, reason: "api"},
		{name: "status message", body: `{"item":{},"status":[{"status":"mess\u0061ge"},{"status":"warning"}]}`, reason: "api"},
		{name: "status null", body: `{"status":null}`, reason: "format"},
		{name: "status object", body: `{"status":{"status":"error"}}`, reason: "format"},
		{name: "status empty", body: `{"status":[]}`, reason: "format"},
		{name: "status scalar entry", body: `{"status":["error"]}`, reason: "format"},
		{name: "status missing level", body: `{"status":[{}]}`, reason: "format"},
		{name: "status non-string level", body: `{"status":[{"status":1}]}`, reason: "format"},
		{name: "status wrong case", body: `{"status":[{"status":"ERROR"}]}`, reason: "format"},
		{name: "status duplicate level", body: `{"status":[{"status":"error","status":"warning"}]}`, reason: "format"},
		{name: "status bad second entry", body: `{"status":[{"status":"message"},{"status":"unknown"}]}`, reason: "format"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			body := &ndmsFixtureBody{reader: strings.NewReader(tt.body)}
			object, reason := readNDMSFixture(t, context.Background(), 200, int64(len(tt.body)), body)
			assertNDMSObjectResult(t, object, reason, tt.want, tt.reason)
		})
	}
}

func TestReadNDMSObjectSize(t *testing.T) {
	const limit = 1048576 // The accepted wire limit is 1 MiB.
	for _, tt := range []struct {
		name            string
		length          int64
		size, wantBytes int
		reason          string
	}{
		{"advertised size too large", limit + 1, 2, 0, "format"},
		{"advertised and actual at limit", limit, limit, limit, ""},
		{"unknown size at limit", -1, limit, limit, ""},
		{"unknown size one over", -1, limit + 1, limit + 1, "format"},
		{"understated size with more unread data", 2, limit + 32, limit + 1, "format"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// Padding keeps the whole body valid JSON at either side of the limit.
			body := &ndmsFixtureBody{reader: strings.NewReader(`{}` + strings.Repeat(" ", tt.size-2))}
			object, reason := readNDMSFixture(t, context.Background(), 200, tt.length, body)
			var want map[string]json.RawMessage
			if tt.reason == "" {
				want = map[string]json.RawMessage{}
			}
			assertNDMSObjectResult(t, object, reason, want, tt.reason)
			assert.Equal(t, tt.wantBytes, body.bytes)
			if tt.wantBytes == 0 {
				assert.Zero(t, body.reads)
			}
		})
	}
}

func TestReadNDMSObjectLifetime(t *testing.T) {
	t.Run("bad URL does not reach transport", func(t *testing.T) {
		client := &http.Client{Transport: ndmsFixtureTransport(func(*http.Request) (*http.Response, error) {
			assert.Fail(t, "malformed URL reached transport")
			return nil, errors.New("synthetic transport detail")
		})}
		object, reason := readNDMSObject(context.Background(), client, "http://%")
		assertNDMSObjectResult(t, object, reason, nil, "read")
	})
	t.Run("transport error is not exposed", func(t *testing.T) {
		client := &http.Client{Transport: ndmsFixtureTransport(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("synthetic transport detail")
		})}
		object, reason := readNDMSObject(context.Background(), client, ndmsFixtureURL)
		assertNDMSObjectResult(t, object, reason, nil, "read")
	})
	t.Run("in-flight request observes caller cancellation", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		client := &http.Client{Transport: ndmsFixtureTransport(func(req *http.Request) (*http.Response, error) {
			cancel()
			assert.Same(t, context.Canceled, req.Context().Err(), "request context error")
			return nil, context.Canceled
		})}
		object, reason := readNDMSObject(ctx, client, ndmsFixtureURL)
		assertNDMSObjectResult(t, object, reason, nil, "read")
	})
	t.Run("body read observes caller cancellation and still closes", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		body := &ndmsFixtureBody{}
		client := &http.Client{Transport: ndmsFixtureTransport(func(req *http.Request) (*http.Response, error) {
			body.reader = ndmsFixtureReadFunc(func(p []byte) (int, error) {
				cancel()
				assert.Same(t, context.Canceled, req.Context().Err(), "request context error during body read")
				return copy(p, `{}`), context.Canceled
			})
			return &http.Response{StatusCode: 200, ContentLength: -1, Body: body}, nil
		})}
		object, reason := readNDMSObject(ctx, client, ndmsFixtureURL)
		assertNDMSObjectResult(t, object, reason, nil, "read")
		assert.Equal(t, 1, body.closes, "canceled response body close count")
	})
	t.Run("read error takes precedence over partial bytes and close error", func(t *testing.T) {
		body := &ndmsFixtureBody{
			reader: ndmsFixtureReadFunc(func(p []byte) (int, error) {
				return copy(p, "\xff"), errors.New("synthetic read detail")
			}),
			closeErr: errors.New("synthetic close detail"),
		}
		object, reason := readNDMSFixture(t, context.Background(), 200, -1, body)
		assertNDMSObjectResult(t, object, reason, nil, "read")
	})
	t.Run("close error does not replace a decoded result", func(t *testing.T) {
		body := &ndmsFixtureBody{reader: strings.NewReader(`{}`), closeErr: errors.New("synthetic close detail")}
		object, reason := readNDMSFixture(t, context.Background(), 200, 2, body)
		assertNDMSObjectResult(t, object, reason, map[string]json.RawMessage{}, "")
	})
}

type ndmsSnapshotReply struct {
	status int
	json   string
	read   func(context.Context, []byte) (int, error)
}

// Script only the transport; the reader still makes and validates both RCI requests.
func checkNDMSSnapshot(t *testing.T, ctx context.Context, replies []ndmsSnapshotReply, want ndmsSnapshot, wantReason string) {
	t.Helper()
	const base = "http://snapshot.invalid"
	urls := []string{base + "/rci/show/ip/policy", base + "/rci/show/rc/ip/hotspot"}
	var bodies []*ndmsFixtureBody
	var contexts []context.Context
	var budget time.Time
	start := time.Now()
	client := &http.Client{Transport: ndmsFixtureTransport(func(req *http.Request) (*http.Response, error) {
		i := len(contexts)
		contexts = append(contexts, req.Context())
		if i >= len(replies) {
			assert.Failf(t, "unexpected request", "request %d: %s %s", i+1, req.Method, req.URL)
			return nil, errors.New("unexpected synthetic request")
		}
		assert.Equal(t, http.MethodGet, req.Method, "request %d method", i+1)
		assert.Equal(t, urls[i], req.URL.String(), "request %d url", i+1)
		assert.Nil(t, req.Body, "request %d body", i+1)
		assert.Empty(t, req.Header, "request %d headers", i+1)
		deadline, ok := req.Context().Deadline()
		if i == 0 {
			budget = deadline
			assert.True(t, ok && !deadline.Before(start.Add(2*time.Second)) && !deadline.After(time.Now().Add(2*time.Second)),
				"catalog request did not receive the two-second snapshot budget")
		} else {
			assert.True(t, ok && deadline.Equal(budget), "hotspot request did not share the catalog deadline")
			assert.Equal(t, 1, bodies[i-1].closes, "catalog response closes before hotspot request")
		}

		reply := replies[i]
		body := &ndmsFixtureBody{reader: strings.NewReader(reply.json), closeErr: errors.New("synthetic close detail")}
		if reply.read != nil {
			body.reader = ndmsFixtureReadFunc(func(p []byte) (int, error) { return reply.read(req.Context(), p) })
		}
		bodies = append(bodies, body)
		return &http.Response{StatusCode: reply.status, ContentLength: -1, Body: body}, nil
	})}

	got, reason := readNDMSSnapshot(ctx, client, base)
	assert.Equal(t, wantReason, reason)
	assert.Equal(t, want, got)
	assert.Len(t, contexts, len(replies))
	for i, reqCtx := range contexts {
		assert.Same(t, context.Canceled, reqCtx.Err(), "request %d context after return", i+1)
	}
	for i, body := range bodies {
		assert.Equal(t, 1, body.closes, "response %d closes", i+1)
		if replies[i].status != 200 {
			assert.Zero(t, body.reads, "non-OK response %d reads", i+1)
		}
	}
}

func TestReadNDMSSnapshotRegressionSuccess(t *testing.T) {
	t.Run("empty but present", func(t *testing.T) {
		checkNDMSSnapshot(t, context.Background(), []ndmsSnapshotReply{
			{status: 200, json: `{}`}, {status: 200, json: `{"host":[]}`},
		}, ndmsSnapshot{policies: []NDMSPolicy{}, hosts: map[string]string{}}, "")
	})
	t.Run("sorted policies, verbatim names, normalized hosts", func(t *testing.T) {
		checkNDMSSnapshot(t, context.Background(), []ndmsSnapshotReply{
			{status: 200, json: `{"z":{"description":" \t"},"a":{"description":"  Selected  ","mark":1},"m":{}," x ":{}}`},
			{status: 200, json: `{"host":[{"mac":"02-00-00-00-00-AA","policy":"a"},{"mac":"0200.0000.00bb"},{"mac":"02:00:00:00:00:CC","policy":" x "}]}`},
		}, ndmsSnapshot{
			policies: []NDMSPolicy{
				{ID: " x ", Name: " x "}, {ID: "a", Name: "  Selected  "}, {ID: "m", Name: "m"}, {ID: "z", Name: "z"},
			},
			hosts: map[string]string{"02:00:00:00:00:aa": "a", "02:00:00:00:00:bb": "", "02:00:00:00:00:cc": " x "},
		}, "")
	})
}

func TestReadNDMSSnapshotRegressionFailures(t *testing.T) {
	const catalog = `{"a":{"description":"Selected"}}`
	for _, tt := range []struct {
		name, reason string
		catalog      ndmsSnapshotReply
		hotspot      ndmsSnapshotReply
	}{
		{name: "catalog access", reason: "access", catalog: ndmsSnapshotReply{status: 401, json: `{"private":"catalog detail"}`}},
		{name: "catalog api envelope", reason: "api", catalog: ndmsSnapshotReply{status: 200, json: `{"status":[{"status":"error","message":"catalog detail"}]}`}},
		{name: "catalog row", reason: "format", catalog: ndmsSnapshotReply{status: 200, json: `{"a":null}`}},
		{name: "blank catalog id", reason: "format", catalog: ndmsSnapshotReply{status: 200, json: `{" \t":{}}`}},
		{name: "description type", reason: "format", catalog: ndmsSnapshotReply{status: 200, json: `{"a":{"description":false}}`}},
		{name: "hotspot upstream failure", reason: "read", hotspot: ndmsSnapshotReply{status: 503, json: `{"private":"hotspot detail"}`}},
		{name: "hotspot absent", reason: "format", hotspot: ndmsSnapshotReply{status: 200, json: `{}`}},
		{name: "hotspot null", reason: "format", hotspot: ndmsSnapshotReply{status: 200, json: `{"host":null}`}},
		{name: "host row", reason: "format", hotspot: ndmsSnapshotReply{status: 200, json: `{"host":[[]]}`}},
		{name: "mac type", reason: "format", hotspot: ndmsSnapshotReply{status: 200, json: `{"host":[{"mac":false}]}`}},
		{name: "mac length", reason: "format", hotspot: ndmsSnapshotReply{status: 200, json: `{"host":[{"mac":"02:00:00:00:00:00:00:01"}]}`}},
		{name: "normalized mac collision including default", reason: "format", hotspot: ndmsSnapshotReply{status: 200, json: `{"host":[{"mac":"02-00-00-00-00-01"},{"mac":"02:00:00:00:00:01","policy":"a"}]}`}},
		{name: "policy type", reason: "format", hotspot: ndmsSnapshotReply{status: 200, json: `{"host":[{"mac":"02:00:00:00:00:01","policy":null}]}`}},
		{name: "explicit empty policy", reason: "format", hotspot: ndmsSnapshotReply{status: 200, json: `{"host":[{"mac":"02:00:00:00:00:01","policy":""}]}`}},
		{name: "unknown policy after known host", reason: "format", hotspot: ndmsSnapshotReply{status: 200, json: `{"host":[{"mac":"02:00:00:00:00:01","policy":"a"},{"mac":"02:00:00:00:00:02","policy":"other"}]}`}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			replies := []ndmsSnapshotReply{tt.catalog}
			if tt.hotspot.status != 0 {
				replies = []ndmsSnapshotReply{{status: 200, json: catalog}, tt.hotspot}
			}
			checkNDMSSnapshot(t, context.Background(), replies, ndmsSnapshot{}, tt.reason)
		})
	}
}

func TestReadNDMSSnapshotRegressionCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	checkNDMSSnapshot(t, ctx, []ndmsSnapshotReply{
		{status: 200, json: `{"a":{}}`},
		{status: 200, read: func(reqCtx context.Context, p []byte) (int, error) {
			cancel()
			assert.Same(t, context.Canceled, reqCtx.Err(), "hotspot read context")
			return copy(p, `{"host":[]}`), context.Canceled
		}},
	}, ndmsSnapshot{}, "read")
}
