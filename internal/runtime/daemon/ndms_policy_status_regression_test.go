package daemon

import (
	"context"
	"maps"
	"reflect"
	"slices"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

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
						t.Fatal("reading cached status must not poll")
						return ndmsSnapshot{}, ""
					},
				},
			}
			if tt.blocked {
				d.apply.startupBlocked = make(chan struct{})
			}

			got := d.NDMSPolicy()
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("cached status = %+v, want %+v (including a non-nil policy list)", got, tt.want)
			}
			if len(got.Policies) > 0 {
				got.Policies[0] = NDMSPolicy{ID: "caller-write"}
				if reread := d.NDMSPolicy(); !reflect.DeepEqual(reread, tt.want) {
					t.Errorf("caller mutation changed cached status: got %+v, want %+v", reread, tt.want)
				}
			}
			if !reflect.DeepEqual(d.ndms.latest.policies, tt.policies) ||
				!maps.Equal(d.ndms.latest.hosts, map[string]string{mac: "selected"}) ||
				d.ndms.reason != tt.reason || !reflect.DeepEqual(d.ndms.accepted, tt.accepted) {
				t.Error("status read changed cached inputs")
			}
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
			if !reflect.DeepEqual(got, wantReady) && !reflect.DeepEqual(got, wantStale) {
				t.Fatalf("observed a status from neither published snapshot: %+v", got)
			}
		}
	})
}
