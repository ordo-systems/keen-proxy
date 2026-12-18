package wanroles

import (
	"maps"
	"slices"
	"testing"
)

// pendingMember continuation only captures a single non-empty space-prefixed
// line immediately after an empty interface entry under a bridge member list.
func TestParseInterfacesPendingMemberContinuation(t *testing.T) {
	const header = `Interface, name = Transit:
             id: Bridge3
    system-name: br3
         global: yes
        members:
          interface, link = no:
`
	for _, tt := range []struct {
		name         string
		continuation string
		want         []string
	}{
		{
			name:         "space-prefixed valid",
			continuation: "               wlan2\n",
			want:         []string{"br3", "wlan2"},
		},
		{
			name:         "whitespace-only consumes pending",
			continuation: "   \n               wlan2\n",
			want:         []string{"br3"},
		},
		{
			name:         "tab-only prefix does not qualify",
			continuation: "\twlan2\n",
			want:         []string{"br3"},
		},
		{
			name:         "following unrelated line not captured",
			continuation: "               wlan2\n               wlan3\n",
			want:         []string{"br3", "wlan2"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := fixtureView(testLinks("br3", "wlan2", "wlan3"), header+tt.continuation, "", nil)
			checkProtected(t, got, tt.want...)
		})
	}
}

// An invalid first id leaves the interface unanchored until a valid id arrives.
func TestParseInterfacesInvalidFirstIDThenValid(t *testing.T) {
	const interfaces = `Interface, name = ISP:
             id: bad id
    system-name: br0
             id: GigabitEthernet0/Vlan2
    system-name: eth2
    description: Broadband
`
	const policy = `policy, name = Policy0:
    table: 42
    route:
        destination: 0.0.0.0/0
            gateway: 0.0.0.0
          interface: GigabitEthernet0/Vlan2
`
	got := fixtureView(testLinks("br0", "eth2"), interfaces, policy, nil)
	checkProtected(t, got, "eth2")
	if got.Protected["eth2"] != policyEgress {
		t.Errorf("eth2 reason = %q, want %q", got.Protected["eth2"], policyEgress)
	}
	wantLabels := map[string]string{"eth2": "Broadband"}
	if !maps.Equal(got.Labels, wantLabels) {
		t.Errorf("labels = %v, want %v", got.Labels, wantLabels)
	}
}

// A second id at the anchored column marks the record conflicting only when its
// value differs from the anchored id.
func TestParseInterfacesSameColumnConflictingID(t *testing.T) {
	for _, tt := range []struct {
		name       string
		secondID   string
		wantReason string
		wantLabels map[string]string
	}{
		{
			name:       "conflicting id excludes link without labels",
			secondID:   "Bridge1",
			wantReason: ambiguousIdentity,
		},
		{
			name:       "identical id preserves non-conflicting record",
			secondID:   "Bridge0",
			wantLabels: map[string]string{"br0": "Home LAN"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			raw := "Interface, name = Home:\n" +
				"             id: Bridge0\n" +
				"             id: " + tt.secondID + "\n" +
				"    system-name: br0\n" +
				"    description: Home LAN\n"
			got := fixtureView(testLinks("br0"), raw, "", nil)
			if tt.wantReason == "" {
				checkProtected(t, got)
			} else {
				checkProtected(t, got, "br0")
				if got.Protected["br0"] != tt.wantReason {
					t.Errorf("br0 reason = %q, want %q", got.Protected["br0"], tt.wantReason)
				}
			}
			if !maps.Equal(got.Labels, tt.wantLabels) {
				t.Errorf("labels = %v, want %v", got.Labels, tt.wantLabels)
			}
		})
	}
}

// Nested members under bridge apply only to an empty bridge field and reset on
// the next same-column field or interface header.
func TestParseInterfacesBridgeMembers(t *testing.T) {
	for _, tt := range []struct {
		name string
		raw  string
		want []string
	}{
		{
			name: "empty bridge recognizes nested members",
			raw: `Interface, name = Transit:
             id: Bridge3
    system-name: br3
         global: yes
         bridge:
             members:
               interface, link = no: wlan2
`,
			want: []string{"br3", "wlan2"},
		},
		{
			name: "nonempty bridge ignores nested members",
			raw: `Interface, name = Transit:
             id: Bridge3
    system-name: br3
         global: yes
         bridge: Bridge0
             members:
               interface, link = no: wlan2
`,
			want: []string{"br3"},
		},
		{
			name: "same-column field resets bridge state",
			raw: `Interface, name = Transit:
             id: Bridge3
    system-name: br3
         global: yes
         bridge:
    description: Transit
             members:
               interface, link = no: wlan2
`,
			want: []string{"br3"},
		},
		{
			name: "next interface header resets bridge state",
			raw: `Interface, name = First:
             id: Bridge3
    system-name: br3
         bridge:
Interface, name = Second:
             id: Bridge4
             members:
               interface, link = no: wlan2
    system-name: br4
         global: yes
`,
			want: []string{"br4"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := fixtureView(testLinks("br3", "br4", "wlan2"), tt.raw, "", nil)
			checkProtected(t, got, tt.want...)
		})
	}
}

// One aligned policy trace pins state resets across orphan fields, repeated
// headers, truncated routes, connected LAN routes, and EOF; no route may bleed
// destination, gateway, or interface refs into a later route.
func TestParsePolicyEgressTrace(t *testing.T) {
	const trace = `          interface: orphan
policy, name = Policy0:
        destination: 0.0.0.0/0
            gateway: 198.51.100.1
          interface: orphan0
    route:
        destination: 203.0.113.0/24
            gateway: 198.51.100.1
          interface: first
policy, name = Policy0:
    route:
        destination: 0.0.0.0/0
    route:
            gateway: 198.51.100.1
          interface: leakdest
    route:
        destination: 192.0.2.0/24
          interface: lan0
    route:
        destination: 0.0.0.0/0
            gateway: 0.0.0.0
          interface: second`
	got := parsePolicyEgress([]byte(trace))
	if !slices.Equal(got, []string{"first", "second"}) {
		t.Fatalf("parsePolicyEgress = %#v, want [first second]", got)
	}
}
