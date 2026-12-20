package api

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/demo"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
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
