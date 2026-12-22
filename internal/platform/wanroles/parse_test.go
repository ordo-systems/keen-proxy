package wanroles

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
	assert.Equal(t, policyEgress, got.Protected["eth2"], "eth2 reason")
	wantLabels := map[string]string{"eth2": "Broadband"}
	assert.Equal(t, wantLabels, got.Labels)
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
				assert.Equal(t, tt.wantReason, got.Protected["br0"], "br0 reason")
			}
			if len(tt.wantLabels) == 0 {
				assert.Empty(t, got.Labels)
			} else {
				assert.Equal(t, tt.wantLabels, got.Labels)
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
	require.Equal(t, []string{"first", "second"}, got)
}

func TestParseInterfacesProxyTypeIgnoresAddress(t *testing.T) {
	for _, tt := range []struct {
		name        string
		raw         string
		wantAddrs   []string
		wantID      string
		wantSystems []string
		wantReason  string
	}{
		{
			name: "type Proxy before address",
			raw: `Interface, name = Proxy0:
             id: Proxy0
           type: Proxy
        address: 192.168.1.1
    system-name: proxy0
         global: yes
`,
			wantID:      "Proxy0",
			wantSystems: []string{"proxy0"},
			wantReason:  "Keenetic WAN role",
		},
		{
			name: "address before type Proxy",
			raw: `Interface, name = Proxy0:
             id: Proxy0
        address: 192.168.1.1
           type: Proxy
`,
		},
		{
			name: "case-insensitive lowercase proxy",
			raw: `Interface, name = Proxy0:
             id: Proxy0
           type: proxy
        address: 192.168.1.1
`,
		},
		{
			name: "case-insensitive uppercase PROXY",
			raw: `Interface, name = Proxy0:
             id: Proxy0
        address: 192.168.1.1
           type: PROXY
`,
		},
		{
			name: "conflicting Proxy and Bridge types keep address",
			raw: `Interface, name = Mixed0:
             id: Mixed0
           type: Proxy
           type: Bridge
        address: 192.168.1.1
`,
			wantAddrs: []string{"192.168.1.1"},
		},
		{
			name: "conflicting Bridge and Proxy types keep address",
			raw: `Interface, name = Mixed1:
             id: Mixed1
           type: Bridge
           type: Proxy
        address: 192.168.1.1
`,
			wantAddrs: []string{"192.168.1.1"},
		},
		{
			name: "conflicting ID with Proxy type keeps address",
			raw: `Interface, name = Pppoe0:
             id: Pppoe0
        address: 198.51.100.10
         global: yes
             id: Proxy0
           type: Proxy
`,
			wantAddrs: []string{"198.51.100.10"},
		},
		{
			name: "non-Proxy type keeps address",
			raw: `Interface, name = Home:
             id: Bridge0
           type: Bridge
        address: 192.168.1.1
`,
			wantAddrs: []string{"192.168.1.1"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			records := parseInterfaces([]byte(tt.raw))
			require.Len(t, records, 1)
			gotAddrs := make([]string, 0, len(records[0].addrs))
			for _, ip := range records[0].addrs {
				gotAddrs = append(gotAddrs, ip.String())
			}
			if len(tt.wantAddrs) == 0 {
				assert.Empty(t, gotAddrs)
			} else {
				assert.Equal(t, tt.wantAddrs, gotAddrs)
			}
			if tt.wantID != "" {
				assert.Equal(t, tt.wantID, records[0].id)
			}
			if len(tt.wantSystems) > 0 {
				assert.Equal(t, tt.wantSystems, records[0].systems)
			}
			if tt.wantReason != "" {
				assert.Equal(t, tt.wantReason, records[0].reason)
			}
		})
	}
}
