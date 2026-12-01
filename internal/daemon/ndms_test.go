package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/devices"
	"github.com/ordo-systems/keen-proxy/internal/model"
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
	if err := os.WriteFile(d.opt.ARPPath, []byte(arp), 0o600); err != nil {
		t.Fatal(err)
	}

	catalog := []NDMSPolicy{{ID: "Policy0", Name: "Selected"}, {ID: "Policy1", Name: "Other"}}
	snapshot := ndmsSnapshot{}
	reason := ndmsRead
	d.readNDMS = func(context.Context) (ndmsSnapshot, string) { return snapshot, reason }
	assertDevice := func(mac, source string, mode model.Mode, name ...string) {
		t.Helper()
		for _, dev := range d.Devices() {
			if dev.MAC == mac {
				if dev.RoutingSource != source || dev.Mode != mode || (len(name) != 0 && dev.Client != name[0]) {
					t.Fatalf("device %s: client=%s source=%s mode=%s, want %s %s %s", mac, dev.Client, dev.RoutingSource, dev.Mode, name, source, mode)
				}
				return
			}
		}
		t.Fatalf("device %s not found", mac)
	}
	assertStatus := func(state, reason string) {
		t.Helper()
		status := d.NDMSPolicy()
		if status.State != state || status.Reason != reason || status.Policies == nil {
			t.Fatalf("status=%+v, want %s/%s and an array", status, state, reason)
		}
	}
	assertArtifacts := func(excluded ...string) {
		t.Helper()
		want := make([]netip.Addr, len(excluded))
		for i, addr := range excluded {
			want[i] = netip.MustParseAddr(addr)
		}
		if !slices.Equal(d.plan.Excluded, want) {
			t.Fatalf("firewall exclusions %v, want %v", d.plan.Excluded, want)
		}
		for _, addr := range excluded {
			if !strings.Contains(firewall.restoreInput, "-s "+addr+" ") && !strings.Contains(firewall.restoreInput, "-s "+addr+"/32 ") {
				t.Fatalf("firewall restore lacks excluded address %s", addr)
			}
		}
	}
	assertSplit := func(addr string) {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(d.opt.RuleSetDir, "clients-split.json"))
		if err != nil || !strings.Contains(string(raw), `"`+addr+`/32"`) {
			t.Fatalf("split rule set for %s: %s (%v)", addr, raw, err)
		}
	}

	// No positive evidence on startup or Apply, so ordinary subnet routing wins.
	d.watch(ctx)
	if err := d.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	before, err := d.compileConfigLocked(d.cfg, d.topology, d.ndms.accepted)
	if err != nil {
		t.Fatal(err)
	}
	assertStatus("unavailable", ndmsRead)
	assertDevice(selectedMAC, "network", "")
	assertArtifacts()

	reason = ""
	snapshot = ndmsSnapshot{policies: catalog, hosts: map[string]string{selectedMAC: "Policy0", defaultMAC: "", manualMAC: "", namedMAC: "Policy0"}}
	d.watch(ctx) // unchanged ARP, selected routing now accepted
	assertStatus("ready", "")
	assertDevice(selectedMAC, "ndms", model.ModeSplit)
	after, err := d.compileConfigLocked(d.cfg, d.topology, d.ndms.accepted)
	if err != nil || !bytes.Equal(before.SingBox, after.SingBox) {
		t.Fatalf("NDMS membership changed the engine configuration: %v", err)
	}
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
	if firewall.applyCalls != applies {
		t.Fatalf("malformed response reinstalled the firewall: %d → %d", applies, firewall.applyCalls)
	}
	reason = ""
	snapshot = ndmsSnapshot{policies: catalog[1:], hosts: map[string]string{selectedMAC: ""}}
	d.watch(ctx)
	assertStatus("stale", ndmsMissing)
	if policies := d.NDMSPolicy().Policies; !slices.Equal(policies, catalog[1:]) {
		t.Fatalf("current catalog should allow choosing a remaining policy: %v", policies)
	}
	assertDevice(selectedMAC, "ndms", model.ModeSplit)
	assertArtifacts("192.0.2.2")

	snapshot = ndmsSnapshot{policies: catalog, hosts: map[string]string{selectedMAC: "", defaultMAC: "Policy0", manualMAC: "Policy0"}}
	blocked := filepath.Join(d.opt.RuleSetDir, "clients-split.json.tmp")
	if err := os.Mkdir(blocked, 0o700); err != nil {
		t.Fatal(err)
	}
	d.watch(ctx)
	assertStatus("stale", ndmsRead)
	assertDevice(selectedMAC, "ndms", model.ModeSplit)
	if !firewall.missing || firewall.applyCalls != applies {
		t.Fatal("a partial publication must stay detached until the accepted plan is republished")
	}
	if err := os.Remove(blocked); err != nil {
		t.Fatal(err)
	}
	d.checkFirewallEvent(ctx, "netfilter_hook")
	assertSplit("192.0.2.1")
	assertArtifacts("192.0.2.2")
	assertDevice(selectedMAC, "ndms", model.ModeSplit)

	firewall.applyErr, firewall.applyErrAt = errors.New("synthetic firewall failure"), firewall.applyCalls+1
	d.watch(ctx)
	assertStatus("stale", ndmsRead)
	assertDevice(selectedMAC, "ndms", model.ModeSplit)
	if !firewall.missing {
		t.Fatal("failed NDMS firewall update did not detach the rejected plan")
	}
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
	if err := d.Apply(ctx, draft); err == nil {
		t.Fatal("expected draft apply to fail")
	}
	if got := d.Config().NDMSPolicy; got != "Policy0" {
		t.Fatalf("rejected draft replaced the applied policy: %q", got)
	}
	assertStatus("ready", "")
	assertDevice(defaultMAC, "ndms", model.ModeSplit)
	assertArtifacts("192.0.2.1")

	// A different selection during an outage cannot inherit Policy0's overlay;
	// the retained catalog keeps the selection usable.
	reason = ndmsRead
	d.watch(ctx)
	if err := d.Apply(ctx, draft); err != nil {
		t.Fatal(err)
	}
	assertStatus("stale", ndmsRead)
	assertDevice(defaultMAC, "network", "")
	assertArtifacts()
	applies = firewall.applyCalls
	d.watch(ctx)
	if firewall.applyCalls != applies {
		t.Fatal("outage duplicated firewall work")
	}
	draft = d.Config()
	draft.NDMSPolicy = ""
	if err := d.Apply(ctx, draft); err != nil {
		t.Fatal(err)
	}
	assertDevice(defaultMAC, "network", "")
	saved, err := model.Load(d.opt.ConfigPath)
	if err != nil || saved.NDMSPolicy != "" || !slices.Equal(saved.Clients, cfg.Clients) {
		t.Fatalf("NDMS runtime changes were persisted: %v (%v)", saved, err)
	}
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
	if status.State != "stale" || status.Reason != ndmsMissing {
		t.Fatalf("status = %+v, want stale/%s", status, ndmsMissing)
	}
	if !slices.Equal(status.Policies, []NDMSPolicy{{ID: "Policy1", Name: "Other"}}) {
		t.Fatalf("catalog = %+v", status.Policies)
	}
	if got := d.ndms.acceptedFor(cfg.NDMSPolicy); got.policy != "" {
		t.Fatalf("a missing selection must not inherit another overlay: %+v", got)
	}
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
	d.ndms.accepted = ndmsRouting{policy: "Policy0", members: map[string]bool{
		"02:00:00:00:00:01": true,
		"02:00:00:00:00:02": true,
		"02:00:00:00:00:03": true,
	}}
	got := map[string]Device{}
	for _, dev := range d.Devices() {
		got[dev.MAC] = dev
	}
	if dev := got["02:00:00:00:00:01"]; dev.RoutingSource != "ndms" || dev.Mode != model.ModeSplit || dev.Client != "Pinned" {
		t.Fatalf("pinned identity should keep NDMS Split despite the conflict: %+v", dev)
	}
	if dev := got["02:00:00:00:00:02"]; dev.RoutingSource != "network" || dev.Mode != model.ModeInherit {
		t.Fatalf("learned NDMS Split must stay suppressed on a conflict: %+v", dev)
	}
	if dev := got["02:00:00:00:00:03"]; dev.RoutingSource != "ndms" || dev.Mode != model.ModeSplit || dev.Client != "Named" {
		t.Fatalf("named identity should follow NDMS: %+v", dev)
	}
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
	d.ndms.accepted = ndmsRouting{policy: "Policy0", members: map[string]bool{
		splitMAC:  true,
		offMAC:    false,
		seenMAC:   true,
		manualMAC: true,
	}}

	got := map[string][]Device{}
	for _, dev := range d.Devices() {
		got[dev.MAC] = append(got[dev.MAC], dev)
	}
	for _, mac := range []string{splitMAC, offMAC, seenMAC} {
		if len(got[mac]) != 1 {
			t.Fatalf("%s rows = %+v, want exactly one", mac, got[mac])
		}
	}
	split := got[splitMAC][0]
	if split.IP != "192.0.2.10" || split.Client != "Split" || split.Mode != model.ModeSplit || split.RoutingSource != "ndms" ||
		split.Online == nil || *split.Online || split.Hostname != "" {
		t.Fatalf("pinned Split projection = %+v", split)
	}
	raw, err := json.Marshal(split)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"online":false`)) || !bytes.Contains(raw, []byte(`"ip":"192.0.2.10"`)) {
		t.Fatalf("pinned projection JSON = %s", raw)
	}
	off := got[offMAC][0]
	if off.IP != "192.0.2.11" || off.Mode != model.ModeOff || off.RoutingSource != "ndms" || off.Online == nil || *off.Online {
		t.Fatalf("pinned Off projection = %+v", off)
	}
	seen := got[seenMAC][0]
	if seen.Online != nil || seen.IP != seenIP || seen.Mode != model.ModeSplit || seen.RoutingSource != "ndms" {
		t.Fatalf("observed row must keep discovery semantics: %+v", seen)
	}
	raw, err = json.Marshal(seen)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(`"online"`)) {
		t.Fatalf("observed row must omit online: %s", raw)
	}
	if _, ok := got[manualMAC]; ok {
		t.Fatalf("explicit override must not gain a synthetic row: %+v", got[manualMAC])
	}
	if _, ok := got[unknownMAC]; ok {
		t.Fatalf("MAC outside the accepted overlay must not gain a synthetic row: %+v", got[unknownMAC])
	}
}
