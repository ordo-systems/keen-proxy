package daemon

import (
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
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
		if err := os.WriteFile(d.opt.ARPPath, []byte(header+rows+peer), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeARP(primary)
	d.mu.Lock()
	blocked, err := d.startLocked(t.Context(), d.applyLocked)
	d.mu.Unlock()
	if err != nil || blocked != nil {
		t.Fatalf("startup: blocked=%t, err=%v", blocked != nil, err)
	}

	check := func(phase string, wantAlias bool, wantPeerName string) {
		t.Helper()
		aliasReturn := "-A " + netfilter.ChainTCP + " -i lan0 -s 192.0.2.11/32 -j RETURN\n"
		primaryReturn := "-A " + netfilter.ChainTCP + " -s 192.0.2.10/32 -j RETURN\n"
		redirect := "-A " + netfilter.ChainTCP + " -i lan0 -s 192.0.2.0/24 -p tcp -j REDIRECT"
		i := strings.Index(runner.restoreInput, aliasReturn)
		j := strings.Index(runner.restoreInput, redirect)
		if (i >= 0) != wantAlias || j < 0 || i > j || !strings.Contains(runner.restoreInput, primaryReturn) {
			t.Errorf("%s: wrong alias bypass (want %t), primary bypass, or subnet redirect:\n%s", phase, wantAlias, runner.restoreInput)
		}
		if got := d.clientName(netip.MustParseAddr("192.0.2.10")); got != name {
			t.Errorf("%s: primary journal name = %q, want %q", phase, got, name)
		}
		if got := d.clientName(netip.MustParseAddr("192.0.2.11")); got != "" {
			t.Errorf("%s: alias broadened journal attribution to %q", phase, got)
		}
		if got := d.clientName(netip.MustParseAddr("192.0.2.12")); got != wantPeerName {
			t.Errorf("%s: peer journal name = %q, want %q", phase, got, wantPeerName)
		}
		peerSource := "-A " + netfilter.ChainTCP + " -i lan0 -s 192.0.2.12/32"
		if !strings.Contains(runner.restoreInput, peerSource+" -p tcp -j REDIRECT") ||
			strings.Contains(runner.restoreInput, peerSource+" -j RETURN") {
			t.Errorf("%s: alias conflict changed the peer's existing positive policy", phase)
		}
	}
	check("startup", false, peerName)
	writeARP(alias + conflict + primary)
	d.watch(t.Context())
	check("alias appears with unchanged primary", true, "")
	writeARP(primary)
	d.watch(t.Context())
	check("alias expires with unchanged primary", false, peerName)
}
