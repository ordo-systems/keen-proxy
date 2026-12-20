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
	"gopkg.in/yaml.v3"
)

func TestNDMSPolicyAPIAndDraft(t *testing.T) {
	s, fake := newServer()
	h := s.Handler()
	const path = "/api/ndms-policy"
	if rec := do(t, h, "GET", path, "", "", lan); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated NDMS catalog status = %d", rec.Code)
	}
	if rec := do(t, h, "GET", path, "", "secret", "8.8.8.8:1234"); rec.Code != http.StatusForbidden {
		t.Fatalf("remote NDMS catalog status = %d", rec.Code)
	}
	rec := do(t, h, "GET", path, "", "secret", lan)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"state":"ready","policies":[]}` || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("empty ready catalog response: %d %v %s", rec.Code, rec.Header(), rec.Body.String())
	}

	const policy = "opaque-router-id"
	preview := do(t, h, "POST", "/api/config/import", `{"yaml":"ndms_policy: `+policy+`"}`, "secret", lan)
	if preview.Code != http.StatusOK || fake.applyCalls != 0 || !strings.Contains(preview.Body.String(), `"ndms_policy":"`+policy+`"`) {
		t.Fatalf("YAML draft preview: %d %s, apply calls=%d", preview.Code, preview.Body, fake.applyCalls)
	}
	if validated := do(t, h, "POST", "/api/config/validate", preview.Body.String(), "secret", lan); validated.Code != http.StatusOK || fake.applyCalls != 0 {
		t.Fatalf("legacy draft validation: %d %s, apply calls=%d", validated.Code, validated.Body, fake.applyCalls)
	}
	applied := do(t, h, "PUT", "/api/config", preview.Body.String(), "secret", lan)
	if applied.Code != http.StatusOK || fake.applyCalls != 1 || fake.cfg.NDMSPolicy != policy {
		t.Fatalf("apply selection: %d %s", applied.Code, applied.Body)
	}
	backup := do(t, h, "GET", "/api/config/yaml", "", "secret", lan)
	cfg := previewYAMLBackup(t, h, backup, s.Token)
	if cfg.NDMSPolicy != policy {
		t.Fatalf("backup selection: %q", cfg.NDMSPolicy)
	}
	redacted := do(t, h, "GET", "/api/config/yaml?redacted=1", "", "secret", lan)
	if redacted.Code != http.StatusOK || strings.Contains(redacted.Body.String(), policy) {
		t.Fatalf("support YAML exposed the private router ID: %d %s", redacted.Code, redacted.Body)
	}
	cleared := do(t, h, "PUT", "/api/config", `{"ndms_policy":""}`, "secret", lan)
	if cleared.Code != http.StatusOK || strings.Contains(cleared.Body.String(), `"ndms_policy"`) || fake.cfg.NDMSPolicy != "" {
		t.Fatalf("clear selection: %d %s", cleared.Code, cleared.Body)
	}
}

func TestNDMSMappedProfilesAPIRoundTrip(t *testing.T) {
	s, fake := newServer()
	h := s.Handler()
	preview := do(t, h, "POST", "/api/config/import", `{"yaml":"ndms_inherit_unassigned: true\nndms_profiles: [{id: private-scope}, {id: private-all, all_groups: true}]\ngroups: [{name: scoped, target: direct, entries: [example.org], ndms_profiles: [private-scope]}]"}`, "secret", lan)
	if preview.Code != http.StatusOK || fake.applyCalls != 0 {
		t.Fatalf("mapping preview: %d %s, apply calls=%d", preview.Code, preview.Body, fake.applyCalls)
	}
	draft := preview.Body.String()
	if validated := do(t, h, "POST", "/api/config/validate", draft, "secret", lan); validated.Code != http.StatusOK || fake.applyCalls != 0 {
		t.Fatalf("mapping validation: %d %s, apply calls=%d", validated.Code, validated.Body, fake.applyCalls)
	}
	for _, invalid := range []struct {
		draft, reason string
	}{
		{`{"ndms_policy":"legacy",` + draft[1:], "cannot be used together"},
		{strings.Replace(draft, `"ndms_profiles":["private-scope"]`, `"ndms_profiles":["missing"]`, 1), "unknown policy ID"},
	} {
		rejected := do(t, h, "POST", "/api/config/validate", invalid.draft, "secret", lan)
		if rejected.Code != http.StatusUnprocessableEntity || !strings.Contains(rejected.Body.String(), invalid.reason) || fake.applyCalls != 0 {
			t.Fatalf("invalid mapping should report %q: %d %s", invalid.reason, rejected.Code, rejected.Body)
		}
	}
	want := []model.NDMSProfile{{ID: "private-scope"}, {ID: "private-all", AllGroups: true}}
	assertMapping := func(cfg *model.Config) {
		t.Helper()
		if !cfg.NDMSInheritUnassigned {
			t.Fatal("NDMS subnet inheritance preference did not round-trip")
		}
		if cfg.NDMSPolicy != "" || !slices.Equal(cfg.NDMSProfiles, want) ||
			len(cfg.Groups) != 1 || cfg.Groups[0].Target != model.TargetDirect || !slices.Equal(cfg.Groups[0].NDMSProfiles, []string{want[0].ID}) {
			t.Fatalf("mapping did not round-trip: profiles=%+v groups=%+v", cfg.NDMSProfiles, cfg.Groups)
		}
	}
	applied := do(t, h, "PUT", "/api/config", draft, "secret", lan)
	if applied.Code != http.StatusOK || fake.applyCalls != 1 {
		t.Fatalf("apply mapping: %d %s", applied.Code, applied.Body)
	}
	current := do(t, h, "GET", "/api/config", "", "secret", lan)
	var cfg model.Config
	if err := json.Unmarshal(current.Body.Bytes(), &cfg); current.Code != http.StatusOK || err != nil {
		t.Fatalf("GET mapping: %d %s (%v)", current.Code, current.Body, err)
	}
	assertMapping(&cfg)
	backup := do(t, h, "GET", "/api/config/yaml", "", "secret", lan)
	restored := previewYAMLBackup(t, h, backup, s.Token)
	assertMapping(restored)

	support := do(t, h, "GET", "/api/config/yaml?redacted=1", "", "secret", lan)
	var redacted model.Config
	if err := yaml.Unmarshal(support.Body.Bytes(), &redacted); support.Code != http.StatusOK || err != nil ||
		strings.Contains(support.Body.String(), "private-") || !strings.Contains(support.Body.String(), "redacted: true") {
		t.Fatalf("support mapping: %d %s (%v)", support.Code, support.Body, err)
	}
	if len(redacted.NDMSProfiles) != 2 || !strings.HasPrefix(redacted.NDMSProfiles[0].ID, "ndms-policy:") ||
		!strings.HasPrefix(redacted.NDMSProfiles[1].ID, "ndms-policy:") || redacted.NDMSProfiles[0].ID == redacted.NDMSProfiles[1].ID ||
		redacted.NDMSProfiles[0].AllGroups || !redacted.NDMSProfiles[1].AllGroups ||
		len(redacted.Groups) != 1 || !slices.Equal(redacted.Groups[0].NDMSProfiles, []string{redacted.NDMSProfiles[0].ID}) {
		t.Fatalf("redaction lost mapping topology: %s", support.Body)
	}
	assertMapping(fake.cfg)
}

func TestNDMSPolicyDemo(t *testing.T) {
	cfg := &model.Config{NDMSPolicy: demo.NDMSPolicyVPN}
	cfg.Defaults()
	d := demo.New(cfg)
	if got := d.NDMSPolicy(); got.State != "ready" || !slices.Equal(got.Policies, []daemon.NDMSPolicy{{ID: demo.NDMSPolicyVPN, Name: "With VPN"}, {ID: demo.NDMSPolicyDirect, Name: "Without VPN"}}) {
		t.Fatalf("demo catalog = %+v", got)
	}
	s := &Server{D: d, Token: "secret"}
	assertDevices := func(source string, mode model.Mode, name ...string) {
		t.Helper()
		res := do(t, s.Handler(), "GET", "/api/devices", "", "secret", lan)
		var devices []daemon.Device
		if err := json.Unmarshal(res.Body.Bytes(), &devices); res.Code != http.StatusOK || err != nil {
			t.Fatalf("demo devices: %d %s (%v)", res.Code, res.Body, err)
		}
		i := slices.IndexFunc(devices, func(dev daemon.Device) bool { return dev.Hostname == "demo-nas.local" })
		if i < 0 || devices[i].Mode != mode || devices[i].RoutingSource != source || (len(name) != 0 && devices[i].Client != name[0]) {
			t.Fatalf("demo NAS should be %s/%s %v: %+v", source, mode, name, devices)
		}
	}
	assertDevices("ndms", model.ModeSplit)
	draft := d.Config()
	draft.NDMSPolicy = demo.NDMSPolicyDirect
	if err := d.Apply(t.Context(), draft); err != nil {
		t.Fatal(err)
	}
	assertDevices("ndms", model.ModeOff)
	// An identity-only row keeps its name but still follows NDMS.
	draft = d.Config()
	draft.Clients = []model.Client{{Name: "NAS", MAC: "f0-18-98-44-55-66", Mode: model.ModeInherit}}
	if err := d.Apply(t.Context(), draft); err != nil {
		t.Fatal(err)
	}
	assertDevices("ndms", model.ModeOff, "NAS")

	// An explicit target alone is an override; the mode keeps inheriting.
	draft = d.Config()
	draft.Clients = []model.Client{{Name: "NAS", MAC: "f0-18-98-44-55-66", Target: model.TargetDirect}}
	if err := d.Apply(t.Context(), draft); err != nil {
		t.Fatal(err)
	}
	assertDevices("manual", model.ModeInherit, "NAS")

	// An explicit mode overrides both the network and NDMS.
	draft = d.Config()
	draft.Clients = []model.Client{{Name: "NAS", MAC: "f0-18-98-44-55-66", Mode: model.ModeFull, Target: model.TargetDirect}}
	if err := d.Apply(t.Context(), draft); err != nil {
		t.Fatal(err)
	}
	assertDevices("manual", model.ModeFull, "NAS")

	// An imported unknown ID keeps the valid catalog and no accepted overlay.
	draft = d.Config()
	draft.NDMSPolicy = "imported-policy"
	if err := d.Apply(t.Context(), draft); err != nil {
		t.Fatal(err)
	}
	if got := d.NDMSPolicy(); got.State != "stale" || got.Reason != "policy_missing" || len(got.Policies) != 2 {
		t.Fatalf("unknown demo selection = %+v, want a selectable stale catalog", got)
	}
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
		if i < 0 || devices[i].Mode != mode || devices[i].RoutingSource != source {
			t.Fatalf("device %s should be %s/%s: %+v", mac, source, mode, devices)
		}
	}
	const printer, nas, unknown = "a4:83:e7:10:20:30", "f0:18:98:44:55:66", "3c:22:fb:77:88:99"
	assertDevice(printer, "ndms", model.ModeSplit)
	assertDevice(nas, "ndms", model.ModeSplit)
	assertDevice(unknown, "network", model.ModeInherit)

	draft := d.Config()
	draft.Groups[0].NDMSProfiles = nil
	if err := d.Apply(t.Context(), draft); err != nil {
		t.Fatal(err)
	}
	assertDevice(printer, "ndms", model.ModeSplit)
	assertDevice(nas, "ndms", model.ModeOff)

	draft = d.Config()
	draft.NDMSProfiles[1].ID = "missing-policy"
	if err := d.Apply(t.Context(), draft); err != nil {
		t.Fatal(err)
	}
	assertDevice(printer, "network", model.ModeInherit)
	assertDevice(nas, "network", model.ModeInherit)
	if got := d.NDMSPolicy(); got.State != "stale" || got.Reason != "policy_missing" || len(got.Policies) != 2 {
		t.Fatalf("missing mapped demo selection = %+v, want a selectable stale catalog", got)
	}

	draft = d.Config()
	draft.NDMSProfiles = nil
	if err := d.Apply(t.Context(), draft); err != nil {
		t.Fatal(err)
	}
	assertDevice(printer, "network", model.ModeInherit)
	assertDevice(nas, "network", model.ModeInherit)
	if got := d.NDMSPolicy(); got.State != "ready" || got.Reason != "" {
		t.Fatalf("cleared mappings = %+v, want a ready catalog", got)
	}
}
