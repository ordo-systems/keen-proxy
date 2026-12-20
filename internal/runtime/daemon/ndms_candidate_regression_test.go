package daemon

import (
	"maps"
	"reflect"
	"slices"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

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
			if changed != tc.changed || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("candidate = (%+v, %t), want (%+v, %t)", got, changed, tc.want, tc.changed)
			}
			if !reflect.DeepEqual(d.ndms, before) || !slices.Equal(cfg.NDMSProfiles, profileOrder) {
				t.Fatal("candidate modified cached state or configured profile order before Apply")
			}
			wantStatus := NDMSPolicyStatus{State: tc.status, Reason: tc.reason, Policies: before.latest.policies}
			if wantStatus.Policies == nil {
				wantStatus.Policies = []NDMSPolicy{}
			}
			if status := d.NDMSPolicy(); !reflect.DeepEqual(status, wantStatus) {
				t.Errorf("policy status = %+v, want %+v", status, wantStatus)
			}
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
	if sharesAccepted != (want == "accepted") || sharesLatest != (want == "latest") {
		t.Errorf("%s shares accepted=%t, latest=%t; want %q", name, sharesAccepted, sharesLatest, want)
	}
}
