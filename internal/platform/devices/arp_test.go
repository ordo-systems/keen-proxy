package devices

import (
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const arpTestHeader = "IP address HW type Flags HW address Mask Device\n"
const arpTestRow = "192.0.2.10 0x1 0x2 02:00:00:00:00:01 * br0\n"

func TestReadARPRejectsFailedScan(t *testing.T) {
	overlong := strings.Repeat("x", 128<<10) + "\n"
	for _, tt := range []struct {
		name, arp string
		wantErr   bool
	}{
		{name: "empty table", arp: arpTestHeader},
		{name: "overlong header", arp: overlong + arpTestRow, wantErr: true},
		{name: "overlong after valid row", arp: arpTestHeader + arpTestRow + overlong, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "arp")
			require.NoError(t, os.WriteFile(path, []byte(tt.arp), 0o600))
			got, err := ReadARP(path, []string{"br0"}, false)
			if tt.wantErr {
				assert.Error(t, err, "ReadARP = %+v", got)
			} else {
				assert.NoError(t, err, "ReadARP = %+v", got)
			}
			assert.Empty(t, got.Unique, "want no neighbors")
			assert.Empty(t, got.Multiple, "want no neighbors")
		})
	}
}

func TestParseARPDiscardsPartialRead(t *testing.T) {
	readErr := errors.New("synthetic read failure")
	for _, contents := range []string{"", arpTestHeader + arpTestRow} {
		arp := io.MultiReader(strings.NewReader(contents), iotest.ErrReader(readErr))
		got, err := parseARP(arp, []string{"br0"}, false)
		assert.ErrorIs(t, err, readErr, "parseARP after %d bytes", len(contents))
		assert.Equal(t, Neighbors{}, got, "parseARP after %d bytes should return no snapshot", len(contents))
	}
	arp := io.MultiReader(strings.NewReader(arpTestHeader+arpTestRow), iotest.ErrReader(readErr))
	assert.Equal(t, Neighbors{}, ParseARP(arp, []string{"br0"}, false), "failed read returned partial ARP snapshot")
}

func TestParseARP(t *testing.T) {
	const arp = `IP address       HW type     Flags       HW address            Mask     Device
192.168.7.104    0x1         0x2         02:00:00:00:00:10     *        br0
192.168.7.254    0x1         0x0         00:00:00:00:00:00     *        br0
10.1.30.5        0x1         0x2         aa:bb:cc:dd:ee:01     *        br1
`
	got := ParseARP(strings.NewReader(arp), []string{"br0"}, false)
	assert.Len(t, got.Unique, 1, "ParseARP(br0) = %v", got)
	assert.Equal(t, "192.168.7.104", got.Unique["02:00:00:00:00:10"].IP.String(), "ParseARP(br0) = %v", got)

	got = ParseARP(strings.NewReader(arp), nil, false)
	assert.Empty(t, got.Unique, "without selected interfaces want no entries, got %v", got)
	assert.Empty(t, got.Multiple, "without selected interfaces want no entries, got %v", got)

	got = ParseARP(strings.NewReader(arp), []string{"*"}, false)
	assert.Empty(t, got.Unique, "interface matching must be exact, got %v", got)
	assert.Empty(t, got.Multiple, "interface matching must be exact, got %v", got)
}

func TestIPv4OwnersMarksConflictsAcrossUniqueAndMultiple(t *testing.T) {
	const arp = `IP address HW type Flags HW address Mask Device
192.0.2.10 0x1 0x2 02:00:00:00:00:01 * br0
192.0.2.10 0x1 0x2 02:00:00:00:00:02 * br1
192.0.2.20 0x1 0x2 02:00:00:00:00:03 * br0
192.0.2.20 0x1 0x2 02:00:00:00:00:03 * br1
192.0.2.30 0x1 0x2 02:00:00:00:00:04 * br0
`
	neighbors := ParseARP(strings.NewReader(arp), []string{"br0", "br1"}, true)
	owners := IPv4Owners(neighbors)
	owner, ok := owners[netip.MustParseAddr("192.0.2.10")]
	require.True(t, ok, "shared IPv4 owner should be present")
	require.Empty(t, owner, "shared IPv4 owner")
	require.Equal(t, "02:00:00:00:00:03", owners[netip.MustParseAddr("192.0.2.20")], "multi-ingress owner of one MAC")
	require.Equal(t, "02:00:00:00:00:04", owners[netip.MustParseAddr("192.0.2.30")], "unique owner")
}

func TestParseARPMultiLANKeepsAmbiguityWithOneEligibleInterface(t *testing.T) {
	const arp = `IP address HW type Flags HW address Mask Device
192.0.2.10 0x1 0x2 02:00:00:00:00:01 * br0
192.0.2.11 0x1 0x2 02:00:00:00:00:01 * br0
`
	neighbors := ParseARP(strings.NewReader(arp), []string{"br0"}, true)
	require.NotContains(t, neighbors.Unique, "02:00:00:00:00:01", "one eligible interface hid a configured multi-LAN ambiguity: %+v", neighbors)
	got := neighbors.Multiple["02:00:00:00:00:01"]
	require.Len(t, got, 2, "filtered multi-LAN bindings = %+v", got)
	require.Equal(t, "192.0.2.10", got[0].IP.String(), "filtered multi-LAN bindings = %+v", got)
	require.Equal(t, "192.0.2.11", got[1].IP.String(), "filtered multi-LAN bindings = %+v", got)
	single := ParseARP(strings.NewReader(arp), []string{"br0"}, false)
	require.Equal(t, "192.0.2.11", single.Unique["02:00:00:00:00:01"].IP.String(), "single-LAN last row")
}

func TestParseARPSingleLANKeepsOnlyDistinctNonPrimaryAliases(t *testing.T) {
	const mac = "02:00:00:00:00:01"
	rows := []string{
		"192.0.2.13 0x1 0x2 " + mac + " * br0\n",
		"192.0.2.11 0x1 0x2 " + mac + " * br0\n",
		arpTestRow,
		"192.0.2.13 0x1 0x2 " + mac + " * br0\n",
		"192.0.2.15 0x1 0x0 " + mac + " * br0\n",
		"192.0.2.16 0x1 0x2 " + mac + " * wan0\n",
		"192.0.2.20 0x1 0x2 02:00:00:00:00:02 * br0\n",
		"192.0.2.20 0x1 0x2 02:00:00:00:00:02 * br0\n",
	}
	primary := ARPBinding{IP: netip.MustParseAddr("192.0.2.10"), Interface: "br0"}
	wantAliases := map[string][]ARPBinding{mac: {
		{IP: netip.MustParseAddr("192.0.2.11"), Interface: "br0"},
		{IP: netip.MustParseAddr("192.0.2.13"), Interface: "br0"},
	}}
	for range 2 {
		got := ParseARP(strings.NewReader(arpTestHeader+strings.Join(rows, "")+arpTestRow), []string{"br0"}, false)
		assert.Equal(t, primary, got.Unique[mac], "single-LAN snapshot = %+v", got)
		assert.Empty(t, got.Multiple, "single-LAN snapshot = %+v", got)
		assert.Equal(t, wantAliases, got.Aliases, "single-LAN snapshot = %+v", got)
		slices.Reverse(rows)
	}
}

func TestParseARPMultipleIngress(t *testing.T) {
	const header = "IP address HW type Flags HW address Mask Device\n"
	rows := []string{
		"192.0.2.10   0x1 0x2 AA:BB:CC:DD:EE:01 * br0",
		"192.0.2.20   0x1 0x2 aa:bb:cc:dd:ee:02 * br1",
		"192.0.2.20   0x1 0x2 aa:bb:cc:dd:ee:02 * br0",
		"192.0.2.30   0x1 0x2 aa:bb:cc:dd:ee:03 * br0",
		"192.0.2.30   0x1 0x2 aa:bb:cc:dd:ee:03 * br1",
		"192.0.2.31   0x1 0x2 AA:BB:CC:DD:EE:03 * br1",
		"192.0.2.30   0x1 0x2 aa:bb:cc:dd:ee:03 * br0",
		"192.0.2.32   0x1 0x2 aa:bb:cc:dd:ee:03 * br1",
		"192.0.2.33   0x1 0x2 aa:bb:cc:dd:ee:03 * wan0",
		"192.0.2.11   0x1 0x2 aa:bb:cc:dd:ee:01 * br10",
		"192.0.2.40   0x1 0x2 aa:bb:cc:dd:ee:04 * wan0",
		"192.0.2.41   0x1 0x2 aa:bb:cc:dd:ee:05 * lo",
		"192.0.2.42   0x1 0x0 00:00:00:00:00:00 * br1",
		"192.0.2.43   0x1 0x2 not-a-mac          * br1",
		"2001:db8::1  0x1 0x2 aa:bb:cc:dd:ee:06 * br1",
		"192.0.2.50   0x1 0x2 aa:bb:cc:dd:ee:07 * br0",
		"192.0.2.51   0x1 0x2 aa:bb:cc:dd:ee:07 * br0",
		"192.0.2.60   0x1 0x2 aa:bb:cc:dd:ee:08 * br1",
	}
	parse := func(interfaces []string) Neighbors {
		return ParseARP(strings.NewReader(header+strings.Join(rows, "\n")), interfaces, true)
	}
	gotSingle := ParseARP(strings.NewReader(header+strings.Join(rows, "\n")), []string{"br0"}, false)
	assert.Equal(t, "192.0.2.51", gotSingle.Unique["aa:bb:cc:dd:ee:07"].IP.String(), "single LAN should keep the last entry, got %+v", gotSingle)
	assert.Empty(t, gotSingle.Multiple, "single LAN should keep the last entry, got %+v", gotSingle)
	want := Neighbors{
		Unique: map[string]ARPBinding{
			"aa:bb:cc:dd:ee:01": {IP: netip.MustParseAddr("192.0.2.10"), Interface: "br0"},
			"aa:bb:cc:dd:ee:02": {IP: netip.MustParseAddr("192.0.2.20"), Interface: "br0"},
			"aa:bb:cc:dd:ee:08": {IP: netip.MustParseAddr("192.0.2.60"), Interface: "br1"},
		},
		Multiple: map[string][]ARPBinding{
			"aa:bb:cc:dd:ee:02": {
				{IP: netip.MustParseAddr("192.0.2.20"), Interface: "br0"},
				{IP: netip.MustParseAddr("192.0.2.20"), Interface: "br1"},
			},
			"aa:bb:cc:dd:ee:03": {
				{IP: netip.MustParseAddr("192.0.2.30"), Interface: "br0"},
				{IP: netip.MustParseAddr("192.0.2.30"), Interface: "br1"},
				{IP: netip.MustParseAddr("192.0.2.31"), Interface: "br1"},
				{IP: netip.MustParseAddr("192.0.2.32"), Interface: "br1"},
			},
			"aa:bb:cc:dd:ee:07": {
				{IP: netip.MustParseAddr("192.0.2.50"), Interface: "br0"},
				{IP: netip.MustParseAddr("192.0.2.51"), Interface: "br0"},
			},
		},
	}
	interfaces := []string{"br0", "br1", "absent"}
	assert.Equal(t, want, parse(interfaces), "ParseARP(%v)", interfaces)
	slices.Reverse(rows)
	assert.Equal(t, want, parse(interfaces), "ParseARP(%v) with reversed rows", interfaces)
}
