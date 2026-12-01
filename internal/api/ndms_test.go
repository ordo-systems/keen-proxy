package api

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/daemon"
	"github.com/ordo-systems/keen-proxy/internal/model"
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
	applied := do(t, h, "PUT", "/api/config", preview.Body.String(), "secret", lan)
	if applied.Code != http.StatusOK || fake.applyCalls != 1 || fake.cfg.NDMSPolicy != policy {
		t.Fatalf("apply selection: %d %s", applied.Code, applied.Body)
	}
	backup := do(t, h, "GET", "/api/config/yaml", "", "secret", lan)
	cfg, err := model.Parse(backup.Body.Bytes())
	if backup.Code != http.StatusOK || err != nil || cfg.NDMSPolicy != policy {
		t.Fatalf("backup selection: %d %s (%v)", backup.Code, backup.Body, err)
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

func TestNDMSPolicyDemo(t *testing.T) {
	cfg := &model.Config{NDMSPolicy: demoNDMSPolicyVPN}
	cfg.Defaults()
	d := NewDemo(cfg)
	if got := d.NDMSPolicy(); got.State != "ready" || !slices.Equal(got.Policies, []daemon.NDMSPolicy{{ID: demoNDMSPolicyVPN, Name: "With VPN"}, {ID: demoNDMSPolicyDirect, Name: "Without VPN"}}) {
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
	draft.NDMSPolicy = demoNDMSPolicyDirect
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
