package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/demo"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/ndms"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestNDMSPolicyAPIAndDraft(t *testing.T) {
	s, fake := newServer()
	h := s.Handler()
	const path = "/api/ndms-policy"
	rec := do(t, h, "GET", path, "", "", lan)
	require.Equal(t, http.StatusUnauthorized, rec.Code, "unauthenticated NDMS catalog status")
	rec = do(t, h, "GET", path, "", "secret", "8.8.8.8:1234")
	require.Equal(t, http.StatusForbidden, rec.Code, "remote NDMS catalog status")
	rec = do(t, h, "GET", path, "", "secret", lan)
	require.Equal(t, http.StatusOK, rec.Code, "empty ready catalog response: %s", rec.Body.String())
	require.Equal(t, `{"state":"ready","policies":[]}`, strings.TrimSpace(rec.Body.String()), "empty ready catalog response")
	require.Equal(t, "no-store", rec.Header().Get("Cache-Control"), "empty ready catalog headers: %v", rec.Header())

	const policy = "opaque-router-id"
	preview := do(t, h, "POST", "/api/config/import", `{"yaml":"ndms_policy: `+policy+`"}`, "secret", lan)
	require.Equal(t, http.StatusOK, preview.Code, "YAML draft preview: %s", preview.Body)
	require.Zero(t, fake.applyCalls, "YAML draft preview")
	require.Contains(t, preview.Body.String(), `"ndms_policy":"`+policy+`"`, "YAML draft preview")

	validated := do(t, h, "POST", "/api/config/validate", preview.Body.String(), "secret", lan)
	require.Equal(t, http.StatusOK, validated.Code, "legacy draft validation: %s", validated.Body)
	require.Zero(t, fake.applyCalls, "legacy draft validation")

	applied := do(t, h, "PUT", "/api/config", preview.Body.String(), "secret", lan)
	require.Equal(t, http.StatusOK, applied.Code, "apply selection: %s", applied.Body)
	require.Equal(t, 1, fake.applyCalls, "apply selection")
	require.Equal(t, policy, fake.cfg.NDMSPolicy, "apply selection")

	backup := do(t, h, "GET", "/api/config/yaml", "", "secret", lan)
	cfg := previewYAMLBackup(t, h, backup, s.Token)
	require.Equal(t, policy, cfg.NDMSPolicy, "backup selection")

	redacted := do(t, h, "GET", "/api/config/yaml?redacted=1", "", "secret", lan)
	require.Equal(t, http.StatusOK, redacted.Code, "support YAML: %s", redacted.Body)
	require.NotContains(t, redacted.Body.String(), policy, "support YAML exposed the private router ID")

	cleared := do(t, h, "PUT", "/api/config", `{"ndms_policy":""}`, "secret", lan)
	require.Equal(t, http.StatusOK, cleared.Code, "clear selection: %s", cleared.Body)
	require.NotContains(t, cleared.Body.String(), `"ndms_policy"`, "clear selection")
	require.Empty(t, fake.cfg.NDMSPolicy, "clear selection")
}

func TestNDMSMappedProfilesAPIRoundTrip(t *testing.T) {
	s, fake := newServer()
	h := s.Handler()
	preview := do(t, h, "POST", "/api/config/import", `{"yaml":"ndms_inherit_unassigned: true\nndms_profiles: [{id: private-scope}, {id: private-all, all_groups: true}]\ngroups: [{name: scoped, target: direct, entries: [example.org], ndms_profiles: [private-scope]}]"}`, "secret", lan)
	require.Equal(t, http.StatusOK, preview.Code, "mapping preview: %s", preview.Body)
	require.Zero(t, fake.applyCalls, "mapping preview")
	draft := preview.Body.String()
	validated := do(t, h, "POST", "/api/config/validate", draft, "secret", lan)
	require.Equal(t, http.StatusOK, validated.Code, "mapping validation: %s", validated.Body)
	require.Zero(t, fake.applyCalls, "mapping validation")
	for _, invalid := range []struct {
		draft, reason string
	}{
		{`{"ndms_policy":"legacy",` + draft[1:], "cannot be used together"},
		{strings.Replace(draft, `"ndms_profiles":["private-scope"]`, `"ndms_profiles":["missing"]`, 1), "unknown policy ID"},
	} {
		rejected := do(t, h, "POST", "/api/config/validate", invalid.draft, "secret", lan)
		require.Equal(t, http.StatusUnprocessableEntity, rejected.Code, "invalid mapping should report %q: %s", invalid.reason, rejected.Body)
		require.Contains(t, rejected.Body.String(), invalid.reason, "invalid mapping")
		require.Zero(t, fake.applyCalls)
	}
	want := []model.NDMSProfile{{ID: "private-scope"}, {ID: "private-all", AllGroups: true}}
	assertMapping := func(cfg *model.Config) {
		t.Helper()
		require.True(t, cfg.NDMSInheritUnassigned, "NDMS subnet inheritance preference did not round-trip")
		require.Empty(t, cfg.NDMSPolicy, "mapping did not round-trip: profiles=%+v groups=%+v", cfg.NDMSProfiles, cfg.Groups)
		require.Equal(t, want, cfg.NDMSProfiles, "mapping did not round-trip")
		require.Len(t, cfg.Groups, 1, "mapping did not round-trip: groups=%+v", cfg.Groups)
		require.Equal(t, model.TargetDirect, cfg.Groups[0].Target)
		require.Equal(t, []string{want[0].ID}, cfg.Groups[0].NDMSProfiles)
	}
	applied := do(t, h, "PUT", "/api/config", draft, "secret", lan)
	require.Equal(t, http.StatusOK, applied.Code, "apply mapping: %s", applied.Body)
	require.Equal(t, 1, fake.applyCalls)
	current := do(t, h, "GET", "/api/config", "", "secret", lan)
	var cfg model.Config
	require.Equal(t, http.StatusOK, current.Code, "GET mapping: %s", current.Body)
	require.NoError(t, json.Unmarshal(current.Body.Bytes(), &cfg), "GET mapping: %s", current.Body)
	assertMapping(&cfg)
	backup := do(t, h, "GET", "/api/config/yaml", "", "secret", lan)
	restored := previewYAMLBackup(t, h, backup, s.Token)
	assertMapping(restored)

	support := do(t, h, "GET", "/api/config/yaml?redacted=1", "", "secret", lan)
	var redacted model.Config
	require.Equal(t, http.StatusOK, support.Code, "support mapping: %s", support.Body)
	require.NoError(t, yaml.Unmarshal(support.Body.Bytes(), &redacted), "support mapping: %s", support.Body)
	require.NotContains(t, support.Body.String(), "private-", "support mapping")
	require.Contains(t, support.Body.String(), "redacted: true", "support mapping")
	require.Len(t, redacted.NDMSProfiles, 2, "redaction lost mapping topology: %s", support.Body)
	require.True(t, strings.HasPrefix(redacted.NDMSProfiles[0].ID, "ndms-policy:"), "redaction lost mapping topology: %s", support.Body)
	require.True(t, strings.HasPrefix(redacted.NDMSProfiles[1].ID, "ndms-policy:"), "redaction lost mapping topology: %s", support.Body)
	require.NotEqual(t, redacted.NDMSProfiles[0].ID, redacted.NDMSProfiles[1].ID, "redaction lost mapping topology: %s", support.Body)
	require.False(t, redacted.NDMSProfiles[0].AllGroups, "redaction lost mapping topology: %s", support.Body)
	require.True(t, redacted.NDMSProfiles[1].AllGroups, "redaction lost mapping topology: %s", support.Body)
	require.Len(t, redacted.Groups, 1, "redaction lost mapping topology: %s", support.Body)
	require.Equal(t, []string{redacted.NDMSProfiles[0].ID}, redacted.Groups[0].NDMSProfiles, "redaction lost mapping topology: %s", support.Body)
	assertMapping(fake.cfg)
}

func TestNDMSPolicyDemo(t *testing.T) {
	cfg := &model.Config{NDMSPolicy: demo.NDMSPolicyVPN}
	cfg.Defaults()
	d := demo.New(cfg)
	got := d.NDMSPolicy()
	require.Equal(t, "ready", got.State, "demo catalog = %+v", got)
	require.Equal(t, []daemon.NDMSPolicy{{ID: demo.NDMSPolicyVPN, Name: "With VPN"}, {ID: demo.NDMSPolicyDirect, Name: "Without VPN"}}, got.Policies, "demo catalog = %+v", got)
	s := &Server{D: d, Token: "secret"}
	assertDevices := func(source string, mode model.Mode, name ...string) {
		t.Helper()
		res := do(t, s.Handler(), "GET", "/api/devices", "", "secret", lan)
		var devices []daemon.Device
		require.Equal(t, http.StatusOK, res.Code, "demo devices: %s", res.Body)
		require.NoError(t, json.Unmarshal(res.Body.Bytes(), &devices), "demo devices: %s", res.Body)
		i := slices.IndexFunc(devices, func(dev daemon.Device) bool { return dev.Hostname == "demo-nas.local" })
		require.GreaterOrEqual(t, i, 0, "demo NAS missing: %+v", devices)
		require.Equal(t, mode, devices[i].Mode, "demo NAS should be %s/%s %v: %+v", source, mode, name, devices)
		require.Equal(t, source, devices[i].RoutingSource, "demo NAS should be %s/%s %v: %+v", source, mode, name, devices)
		if len(name) != 0 {
			require.Equal(t, name[0], devices[i].Client, "demo NAS should be %s/%s %v: %+v", source, mode, name, devices)
		}
	}
	assertDevices("ndms", model.ModeSplit)
	draft := d.Config()
	draft.NDMSPolicy = demo.NDMSPolicyDirect
	require.NoError(t, d.Apply(t.Context(), draft))
	assertDevices("ndms", model.ModeOff)
	// An identity-only row keeps its name but still follows NDMS.
	draft = d.Config()
	draft.Clients = []model.Client{{Name: "NAS", MAC: "f0-18-98-44-55-66", Mode: model.ModeInherit}}
	require.NoError(t, d.Apply(t.Context(), draft))
	assertDevices("ndms", model.ModeOff, "NAS")

	// An explicit target alone is an override; the mode keeps inheriting.
	draft = d.Config()
	draft.Clients = []model.Client{{Name: "NAS", MAC: "f0-18-98-44-55-66", Target: model.TargetDirect}}
	require.NoError(t, d.Apply(t.Context(), draft))
	assertDevices("manual", model.ModeInherit, "NAS")

	// An explicit mode overrides both the network and NDMS.
	draft = d.Config()
	draft.Clients = []model.Client{{Name: "NAS", MAC: "f0-18-98-44-55-66", Mode: model.ModeFull, Target: model.TargetDirect}}
	require.NoError(t, d.Apply(t.Context(), draft))
	assertDevices("manual", model.ModeFull, "NAS")

	// An imported unknown ID keeps the valid catalog and no accepted overlay.
	draft = d.Config()
	draft.NDMSPolicy = "imported-policy"
	require.NoError(t, d.Apply(t.Context(), draft))
	got = d.NDMSPolicy()
	require.Equal(t, "stale", got.State, "unknown demo selection = %+v", got)
	require.Equal(t, "policy_missing", got.Reason, "unknown demo selection = %+v", got)
	require.Len(t, got.Policies, 2, "unknown demo selection = %+v", got)
}

func TestNDMSDemoMappedProfiles(t *testing.T) {
	cfg := &model.Config{
		NDMSProfiles: []model.NDMSProfile{{ID: demo.NDMSPolicyVPN}, {ID: demo.NDMSPolicyDirect, AllGroups: true}},
		Groups: []model.Group{{
			Name: "Scoped", Target: model.TargetDirect, Entries: []string{"example.org"},
			Disabled: true, NDMSProfiles: []string{demo.NDMSPolicyVPN},
		}},
	}
	cfg.Defaults()
	d := demo.New(cfg)
	assertDevice := func(mac, source string, mode model.Mode) {
		t.Helper()
		devices := d.Devices()
		i := slices.IndexFunc(devices, func(dev daemon.Device) bool { return dev.MAC == mac })
		require.GreaterOrEqual(t, i, 0, "device %s missing: %+v", mac, devices)
		require.Equal(t, mode, devices[i].Mode, "device %s should be %s/%s: %+v", mac, source, mode, devices)
		require.Equal(t, source, devices[i].RoutingSource, "device %s should be %s/%s: %+v", mac, source, mode, devices)
	}
	const printer, nas, unknown = "a4:83:e7:10:20:30", "f0:18:98:44:55:66", "3c:22:fb:77:88:99"
	assertDevice(printer, "ndms", model.ModeSplit)
	assertDevice(nas, "ndms", model.ModeSplit)
	assertDevice(unknown, "network", model.ModeInherit)

	draft := d.Config()
	draft.Groups[0].NDMSProfiles = nil
	require.NoError(t, d.Apply(t.Context(), draft))
	assertDevice(printer, "ndms", model.ModeSplit)
	assertDevice(nas, "ndms", model.ModeOff)

	draft = d.Config()
	draft.NDMSProfiles[1].ID = "missing-policy"
	require.NoError(t, d.Apply(t.Context(), draft))
	assertDevice(printer, "network", model.ModeInherit)
	assertDevice(nas, "network", model.ModeInherit)
	got := d.NDMSPolicy()
	require.Equal(t, "stale", got.State, "missing mapped demo selection = %+v", got)
	require.Equal(t, "policy_missing", got.Reason, "missing mapped demo selection = %+v", got)
	require.Len(t, got.Policies, 2, "missing mapped demo selection = %+v", got)

	draft = d.Config()
	draft.NDMSProfiles = nil
	require.NoError(t, d.Apply(t.Context(), draft))
	assertDevice(printer, "network", model.ModeInherit)
	assertDevice(nas, "network", model.ModeInherit)
	got = d.NDMSPolicy()
	require.Equal(t, "ready", got.State, "cleared mappings = %+v", got)
	require.Empty(t, got.Reason, "cleared mappings = %+v", got)
}

func TestNDMSDNSAPIAndDemo(t *testing.T) {
	s, fake := newServer()
	fake.ndmsDNS = &daemon.NDMSDNSStatus{
		State:   "ready",
		Records: []model.DNSRecord{{Name: "router.home.arpa", IP: "192.168.1.1"}},
	}
	h := s.Handler()
	require.Equal(t, http.StatusUnauthorized, do(t, h, "GET", "/api/ndms-dns", "", "", lan).Code)
	rec := do(t, h, "GET", "/api/ndms-dns", "", s.Token, lan)
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	var got daemon.NDMSDNSStatus
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.Equal(t, *fake.ndmsDNS, got)

	cfg := &model.Config{
		DNS:    model.DNS{NDMSRecords: true},
		Groups: []model.Group{{Name: "lan", Target: model.TargetDirect, Entries: []string{"router.home.arpa", "other.home.arpa"}}},
	}
	cfg.Defaults()
	d := demo.New(cfg)
	demoStatus := d.NDMSLocalDNS(t.Context())
	require.Equal(t, "ready", demoStatus.State)
	require.Equal(t, []model.DNSRecord{
		{Name: "router.home.arpa", IP: "192.168.1.1"},
		{Name: "printer.home.arpa", IP: "192.168.1.50"},
	}, demoStatus.Records)

	refreshed, err := d.RefreshDomains(t.Context(), []string{"router.home.arpa", "other.home.arpa"}, false)
	require.NoError(t, err)
	var names []string
	for _, r := range refreshed.Records {
		names = append(names, r.Name)
	}
	require.NotContains(t, names, "router.home.arpa", "demo NDMS local record must be excluded from domain refresh")
	require.Contains(t, names, "other.home.arpa")
}

func TestParseNDMInterfacesInventoryPrecedence(t *testing.T) {
	const raw = `id: unheaded
address: 192.0.2.1
Interface, name = invalid
      description: field before id
               id: ignored
          address: 192.0.2.2
Interface, name = tunnel
               id: repeated
      system-name: wg0
      system-name: wg0
             type: wIREgUARD
        defaultgw: no
      description: Tunnel: primary
          address: 192.0.2.8/24
          address: 192.0.2.4
          address: 192.0.2.8
        wireguard:
                        id: nested
                   address: 192.0.2.3
              server-owned:
Interface, name = shared
             id: other
           type: Ethernet
      defaultgw: yes
        address: 192.0.2.4
Interface, name = shared-again
             id: third
        address: 192.0.2.4
Interface, name = duplicate-id
             id: repeated
    system-name: lan0
    system-name: lan1
    system-name: lan0
    description: discarded
    description: ` + "\x07" + `rejected
           type: Wireguard
           type: Ethernet
      defaultgw: yes
      defaultgw: YES
        address: 0.0.0.0/0
        address: 127.23.1.2/24
        address: 2001:db8::1
        address: ::ffff:192.0.2.10
        address: 192.0.2.11/33
        address: invalid
        address: 192.0.2.6
        address: 192.0.2.7
`
	first := netip.MustParseAddr("192.0.2.8")
	shared := netip.MustParseAddr("192.0.2.4")
	conflict := ndmInterface{record: 5, systemName: " "}
	assertNDMInterfaceParse(t, raw, false, map[netip.Addr]ndmInterface{
		first:                            {record: 2, systemName: "wg0", label: "Tunnel: primary", wireguard: true, assignedAddrs: []netip.Addr{first, shared}},
		shared:                           {record: -1, wireguard: true, defaultGW: true},
		netip.MustParseAddr("192.0.2.6"): conflict,
		netip.MustParseAddr("192.0.2.7"): conflict,
	})
}

func TestParseNDMInterfacesMalformedRecordBoundary(t *testing.T) {
	raw := `Interface, name = broken
               id: reused
          address: 192.0.2.1
               id: unexpected
          address: 192.0.2.2
Interface, name = intact
               id: reused
      description: valid
      description: ` + strings.Repeat("x", 254) + `
          address: 192.0.2.3
Interface, name = final
               id: final
             type: Wireguard
      description: ` + strings.Repeat("y", 253) + `
          address: 192.0.2.4`
	assertNDMInterfaceParse(t, raw, false, map[netip.Addr]ndmInterface{
		netip.MustParseAddr("192.0.2.3"): {record: 2},
		netip.MustParseAddr("192.0.2.4"): {record: 3, id: "final", label: strings.Repeat("y", 253), wireguard: true},
	})
}

func TestParseNDMInterfacesSingleRecord(t *testing.T) {
	const header = "Interface, name = tunnel\n"
	// Field names are right-aligned; every top-level colon is at index 12.
	const base = "          id: tunnel\n        type: Wireguard\n     address: 192.0.2.5/24\n"
	const section = "   wireguard:\n"
	const marker = "                server-owned:\n"
	const secondary = "     address: 192.0.2.6\n"
	for _, tc := range []struct {
		name, raw      string
		discard, owned bool
		hasSecondary   bool
	}{
		{name: "unheaded", raw: base + section + marker, owned: true},
		{name: "single report omits address group", raw: base + secondary + section + marker, owned: true, hasSecondary: true},
		{name: "headers tolerated before id", raw: header + header + base + section + marker + "   defaultgw: no\n", owned: true},
		{name: "heading after fields discards report", raw: base + section + marker + header, discard: true},
		{name: "duplicate id discards report", raw: base + "          id: tunnel\n", discard: true},
		{name: "marker before section", raw: base + marker + section},
		{name: "marker after intervening top-level field", raw: base + section + " description:\n" + marker},
		{name: "scalar wireguard section", raw: base + "   wireguard: enabled\n" + marker},
		{name: "scalar marker", raw: base + section + "                server-owned: yes\n"},
		{name: "marker at top-level column", raw: base + section + "server-owned:\n"},
		{name: "misaligned id and subsequent heading", raw: "id: tunnel\n" + header + base, discard: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var want map[netip.Addr]ndmInterface
			if !tc.discard {
				entry := ndmInterface{record: 1, id: "tunnel", wireguard: true, vpnServer: tc.owned}
				want = map[netip.Addr]ndmInterface{
					netip.MustParseAddr("192.0.2.5"): entry,
				}
				if tc.hasSecondary {
					want[netip.MustParseAddr("192.0.2.6")] = entry
				}
			}
			assertNDMInterfaceParse(t, tc.raw, true, want)
		})
	}
}

func TestParseNDMInterfacesUnavailableOrMalformedReply(t *testing.T) {
	const head = "Interface, name = lan\n      id: lan\n address: 192.0.2.9\n"
	for _, tc := range []struct {
		name, raw string
		want      map[netip.Addr]ndmInterface
	}{
		{name: "empty"},
		{name: "nonempty without records", raw: "ignored\n", want: map[netip.Addr]ndmInterface{}},
		{name: "configurator status after data", raw: head + "  Configurator   error[123]: failed\n"},
		{name: "error status after data", raw: head + "Error: unavailable\n"},
		{name: "unsupported command", raw: head + "Command not found: show interface\n"},
		{name: "configurator command missing", raw: head + "Core::Configurator: not found: show interface\n"},
		{name: "oversized line after data", raw: head + head + strings.Repeat("x", 64*1024)},
		{
			name: "error-like field value is data",
			raw:  "Interface, name = lan\n         id: lan\n    address: 192.0.2.9\ndescription: error[123]: example\n",
			want: map[netip.Addr]ndmInterface{
				netip.MustParseAddr("192.0.2.9"): {record: 1, id: "lan", label: "error[123]: example"},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertNDMInterfaceParse(t, tc.raw, false, tc.want)
		})
	}
}

func assertNDMInterfaceParse(t *testing.T, raw string, single bool, want map[netip.Addr]ndmInterface) {
	t.Helper()
	assert.Equal(t, want, parseNDMInterfaces([]byte(raw), single), "parsed interfaces")
}

func TestReadNDMAdmission(t *testing.T) {
	for _, tc := range []struct {
		name, command string
		cancelled     bool
		expired       bool
		dispatch      bool
	}{
		{name: "cancelled", command: "show interface", cancelled: true},
		{name: "expired", command: "show wireguard-server", expired: true},
		{name: "empty-command"},
		{name: "unknown-command", command: "show interface extra"},
		{name: "inventory", command: "show interface", dispatch: true},
		{name: "wireguard", command: "show wireguard-server", dispatch: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deadline := time.Now().Add(time.Minute)
			if tc.expired {
				deadline = time.Now().Add(-time.Minute)
			}
			ctx, cancel := context.WithDeadline(t.Context(), deadline)
			defer cancel()
			if tc.cancelled {
				cancel()
			}
			var commandCtx context.Context
			calls := 0
			got := readNDM(ctx, tc.command, func(child context.Context, program string, args ...string) *exec.Cmd {
				require.True(t, tc.dispatch, "rejected request reached dispatch: %q %v", program, args)
				calls++
				commandCtx = child
				assert.Equal(t, "/bin/ndmc", program, "unexpected dispatch: %q %v", program, args)
				assert.Equal(t, []string{"-c", tc.command}, args, "unexpected dispatch: %q %v", program, args)
				gotDeadline, ok := child.Deadline()
				assert.True(t, ok, "dispatch lost the active request deadline: deadline=%v err=%v", gotDeadline, child.Err())
				assert.True(t, gotDeadline.Equal(deadline), "dispatch lost the active request deadline: deadline=%v err=%v", gotDeadline, child.Err())
				assert.NoError(t, child.Err(), "dispatch lost the active request deadline: deadline=%v", gotDeadline)
				// Preassigned output makes StdoutPipe reject before creating a
				// descriptor. The fake has no executable and never starts.
				return &exec.Cmd{Stdout: io.Discard}
			})
			assert.Nil(t, got, "unavailable output = %q", got)
			if tc.dispatch {
				require.Equal(t, 1, calls, "dispatch calls")
				assert.Same(t, context.Canceled, commandCtx.Err(), "command scope must end without canceling the request")
				assert.NoError(t, ctx.Err(), "command scope must end without canceling the request")
			}
		})
	}
}

const (
	ndmShowInterfaces      = ndms.CmdShowInterfaces
	ndmShowWireGuardServer = ndms.CmdShowWireGuardServer
)

func readNDM(ctx context.Context, command string, commandContext func(context.Context, string, ...string) *exec.Cmd) []byte {
	return ndms.RunCLI(ctx, command, commandContext)
}

func toNDMSInterface(entry ndmInterface) ndms.Interface {
	return ndms.Interface{
		Record:        entry.record,
		ID:            entry.id,
		SystemName:    entry.systemName,
		Label:         entry.label,
		WireGuard:     entry.wireguard,
		DefaultGW:     entry.defaultGW,
		VPNServer:     entry.vpnServer,
		AssignedAddrs: entry.assignedAddrs,
	}
}

func ndmInterfaces(raw []byte) map[netip.Addr]ndmInterface {
	return fromNDMSInterfaces(ndms.ParseInterfaces(raw))
}

func parseNDMInterfaces(raw []byte, single bool) map[netip.Addr]ndmInterface {
	if single {
		return fromNDMSInterfaces(ndms.ParseWireGuardServer(raw))
	}
	return fromNDMSInterfaces(ndms.ParseInterfaces(raw))
}

func markNDMWireGuardServer(ndm map[netip.Addr]ndmInterface, raw []byte) {
	if len(ndm) == 0 {
		return
	}
	converted := make(map[netip.Addr]ndms.Interface, len(ndm))
	for addr, entry := range ndm {
		converted[addr] = toNDMSInterface(entry)
	}
	ndms.MarkWireGuardServer(converted, raw)
	for addr, entry := range converted {
		ndm[addr] = fromNDMSInterface(entry)
	}
}
