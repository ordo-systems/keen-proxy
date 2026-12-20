package daemon

import (
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWatchdogSingleLANOffAliasAppearsAndDisappears(t *testing.T) {
	holdMemoryLimit(t)
	const (
		mac      = "02:00:00:00:00:01"
		peerMAC  = "02:00:00:00:00:02"
		name     = "Single LAN device"
		peerName = "Peer"
		header   = "IP address HW type Flags HW address Mask Device\n"
		primary  = "192.0.2.10 0x1 0x2 " + mac + " * lan0\n"
		alias    = "192.0.2.11 0x1 0x2 " + mac + " * lan0\n"
		conflict = "192.0.2.12 0x1 0x2 " + mac + " * lan0\n"
		peer     = "192.0.2.12 0x1 0x2 " + peerMAC + " * lan0\n"
	)
	cfg := quietConfig(t)
	cfg.LAN = model.LAN{Interface: "lan0", WAN: "wan0"}
	cfg.Networks = []model.Network{{CIDR: "192.0.2.0/24", Mode: model.ModeSplit}}
	cfg.Clients = []model.Client{
		{MAC: mac, Name: name, Mode: model.ModeOff},
		{MAC: peerMAC, Name: peerName, Mode: model.ModeSplit},
	}
	runner := &watchdogRunner{missing: true}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)
	writeARP := func(rows string) {
		t.Helper()
		require.NoError(t, os.WriteFile(d.opt.ARPPath, []byte(header+rows+peer), 0o600))
	}
	writeARP(primary)
	d.mu.Lock()
	blocked, err := d.startLocked(t.Context(), d.applyLocked)
	d.mu.Unlock()
	require.NoError(t, err, "startup")
	require.Nil(t, blocked, "startup")

	check := func(phase string, wantAlias bool, wantPeerName string) {
		t.Helper()
		aliasReturn := "-A " + netfilter.ChainTCP + " -i lan0 -s 192.0.2.11/32 -j RETURN\n"
		primaryReturn := "-A " + netfilter.ChainTCP + " -s 192.0.2.10/32 -j RETURN\n"
		redirect := "-A " + netfilter.ChainTCP + " -i lan0 -s 192.0.2.0/24 -p tcp -j REDIRECT"
		i := strings.Index(runner.restoreInput, aliasReturn)
		j := strings.Index(runner.restoreInput, redirect)
		if wantAlias {
			assert.GreaterOrEqual(t, i, 0, "%s: wrong alias bypass (want %t), primary bypass, or subnet redirect:\n%s", phase, wantAlias, runner.restoreInput)
		} else {
			assert.Equal(t, -1, i, "%s: wrong alias bypass (want %t), primary bypass, or subnet redirect:\n%s", phase, wantAlias, runner.restoreInput)
		}
		assert.GreaterOrEqual(t, j, 0, "%s: wrong alias bypass (want %t), primary bypass, or subnet redirect:\n%s", phase, wantAlias, runner.restoreInput)
		assert.LessOrEqual(t, i, j, "%s: wrong alias bypass (want %t), primary bypass, or subnet redirect:\n%s", phase, wantAlias, runner.restoreInput)
		assert.Contains(t, runner.restoreInput, primaryReturn, "%s: wrong alias bypass (want %t), primary bypass, or subnet redirect", phase, wantAlias)
		assert.Equal(t, name, d.clientName(netip.MustParseAddr("192.0.2.10")), "%s: primary journal name", phase)
		assert.Empty(t, d.clientName(netip.MustParseAddr("192.0.2.11")), "%s: alias broadened journal attribution", phase)
		assert.Equal(t, wantPeerName, d.clientName(netip.MustParseAddr("192.0.2.12")), "%s: peer journal name", phase)
		peerSource := "-A " + netfilter.ChainTCP + " -i lan0 -s 192.0.2.12/32"
		assert.Contains(t, runner.restoreInput, peerSource+" -p tcp -j REDIRECT", "%s: alias conflict changed the peer's existing positive policy", phase)
		assert.NotContains(t, runner.restoreInput, peerSource+" -j RETURN", "%s: alias conflict changed the peer's existing positive policy", phase)
	}
	check("startup", false, peerName)
	writeARP(alias + conflict + primary)
	d.watch(t.Context())
	check("alias appears with unchanged primary", true, "")
	writeARP(primary)
	d.watch(t.Context())
	check("alias expires with unchanged primary", false, peerName)
}
