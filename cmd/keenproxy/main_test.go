package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/demo"
	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStartupStateRequiresAnActiveDaemonOrAPIBindWhenParked(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { occupied.Close() })

	for _, tc := range []struct {
		name       string
		addr       string
		mode       string
		listenFail bool
	}{
		{name: "parked and bound", addr: "127.0.0.1:0", mode: "management-only"},
		{name: "parked but cannot bind", addr: occupied.Addr().String(), mode: "management-only", listenFail: true},
		{name: "active even if API cannot bind", addr: occupied.Addr().String(), mode: "active", listenFail: true},
		{name: "bound without startup outcome", addr: "127.0.0.1:0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cfg := &model.Config{API: model.API{Listen: tc.addr, TokenFile: filepath.Join(dir, "token")}}
			log := slog.New(slog.NewTextHandler(io.Discard, nil))
			path := filepath.Join(dir, "startup-state")
			state := make(chan string, 1)
			listening := make(chan context.Context, 1)
			if tc.mode != "" {
				state <- tc.mode
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			called := false
			err := serveAPI(ctx, cfg.API, demo.New(cfg), nil, log, func(apiCtx context.Context) {
				called = true
				listening <- apiCtx
				if tc.mode == "" {
					cancel()
				}
				publishStartupState(ctx, state, listening, path, log)
				cancel()
			})
			if tc.listenFail {
				require.Error(t, err, "serveAPI: listening callback called = %t", called)
				require.False(t, called, "serveAPI: listening callback called")
			} else {
				require.NoError(t, err, "serveAPI: listening callback called = %t", called)
				require.True(t, called, "serveAPI: listening callback called")
			}
			if tc.listenFail {
				if tc.mode != "active" {
					cancel()
				}
				publishStartupState(ctx, state, listening, path, log)
			}
			got, err := os.ReadFile(path)
			if tc.mode == "active" || (tc.mode == "management-only" && !tc.listenFail) {
				require.NoError(t, err, "startup state")
				require.Equal(t, fmt.Sprintf("%s %d\n", tc.mode, os.Getpid()), string(got), "startup state")
			} else {
				require.ErrorIs(t, err, os.ErrNotExist, "unexpected startup state = %q", got)
			}
		})
	}
}

func TestPublishStartupStateParkedCancelledBeforeAPIListening(t *testing.T) {
	path := filepath.Join(t.TempDir(), "startup-state")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The unbuffered handoff proves the parked result was received before
	// cancellation; a nil listening channel expresses that the API never
	// reports a bound listener.
	state := make(chan string)
	done := make(chan struct{})
	go func() {
		defer close(done)
		publishStartupState(ctx, state, nil, path, log)
	}()

	watchdog := time.NewTimer(5 * time.Second)
	defer watchdog.Stop()
	select {
	case state <- "management-only":
	case <-watchdog.C:
		require.FailNow(t, "publishStartupState did not receive the parked handoff")
	}

	cancel()

	select {
	case <-done:
	case <-watchdog.C:
		require.FailNow(t, "publishStartupState did not return after cancellation")
	}
	_, err := os.Lstat(path)
	require.ErrorIs(t, err, os.ErrNotExist, "startup marker Lstat")
}

func TestNewAPITokenIsNotLogged(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer occupied.Close()
	cfg := &model.Config{}
	cfg.API.Listen = occupied.Addr().String()
	cfg.API.TokenFile = filepath.Join(t.TempDir(), "token")
	var logs strings.Builder
	log := slog.New(slog.NewTextHandler(&logs, nil))
	// Token creation runs before bind. A held port exercises that branch
	// without starting an HTTP server.
	require.Error(t, serveAPI(t.Context(), cfg.API, demo.New(cfg), nil, log, nil), "occupied API listener unexpectedly started")
	raw, err := os.ReadFile(cfg.API.TokenFile)
	require.NoError(t, err)
	token := strings.TrimSpace(string(raw))
	require.NotEmpty(t, token, "token creation did not complete")
	require.Contains(t, logs.String(), "login token created", "token creation did not complete")
	require.NotContains(t, logs.String(), token, "login token was logged")
}

func TestDryRunPropagatesProtectedPrefixes(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")
	raw := []byte("dns: {upstreams: [\"https://1.1.1.1/dns-query\"]}\n" +
		"networks:\n  - {name: Home, cidr: 192.168.7.0/24, mode: split, target: direct}\n")
	require.NoError(t, os.WriteFile(configPath, raw, 0o600))
	protected := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.7/32")}
	out, err := dryRunOutput(configPath, filepath.Join(dir, "arp"), filepath.Join(dir, "rule-sets"), false, func(*model.Config) (topology.Topology, error) {
		return topology.Topology{ProtectedPrefixes: protected}, nil
	})
	require.NoError(t, err)
	require.Equal(t, protected, out.Plan.ProtectedPrefixes, "ProtectedPrefixes")
	rules := out.Plan.Render()
	for _, prefix := range protected {
		assert.Contains(t, rules, "-d "+prefix.String()+" -j RETURN", "dry-run plan lost protected destination %s", prefix)
	}

	const profile = "synthetic-connection-secret"
	const ruleSet = "synthetic-private-rule-set"
	const dnsRuleSet = "synthetic-dns-rule-set"
	ruleDir := filepath.Join(dir, "rule-sets")
	dnsDir := filepath.Join(dir, "run", "dns-rule-sets")
	dnsFile := compile.DomainTag(model.Group{Name: "Foreign", Target: model.TargetDirect, Entries: []string{"example.org"}}) + ".json"
	out.SingBox = []byte(profile)
	out.RuleSets = map[string][]byte{
		"clients.json": []byte(ruleSet),
		dnsFile:        []byte(dnsRuleSet),
	}
	for _, sensitive := range []bool{false, true} {
		var got strings.Builder
		require.NoError(t, writeDryRun(&got, out, ruleDir, dnsDir, sensitive))
		text := got.String()
		if sensitive {
			require.Contains(t, text, profile, "unexpected dry-run output (sensitive=%t)", sensitive)
			require.Contains(t, text, ruleSet, "unexpected dry-run output (sensitive=%t)", sensitive)
			require.Contains(t, text, dnsRuleSet, "unexpected dry-run output (sensitive=%t)", sensitive)
			require.Contains(t, text, "\n# "+ruleDir+"/clients.json\n", "non-DNS rule-set header should use ruleSetDir")
			require.Contains(t, text, "\n# "+dnsDir+"/"+dnsFile+"\n", "DNS rule-set header should use dnsRuleSetDir")
		} else {
			require.NotContains(t, text, profile, "unexpected dry-run output (sensitive=%t)", sensitive)
			require.NotContains(t, text, ruleSet, "unexpected dry-run output (sensitive=%t)", sensitive)
			require.NotContains(t, text, dnsRuleSet, "unexpected dry-run output (sensitive=%t)", sensitive)
		}
		require.Contains(t, text, "# jumps\niptables", "unexpected dry-run output (sensitive=%t)", sensitive)
	}
	var fallback strings.Builder
	require.NoError(t, writeDryRun(&fallback, out, ruleDir, "", true))
	require.Contains(t, fallback.String(), "\n# "+ruleDir+"/"+dnsFile+"\n", "empty dnsRuleSetDir should fall back to ruleSetDir")
}

func TestNFTCLIReadOnlyModesRejectLegacyConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte("{}\n"), 0o600))
	for _, mode := range []string{"-check-nft", "-verify-nft"} {
		t.Run(mode, func(t *testing.T) {
			stdout, stderr, code := runKeenproxy(t, mode, "-config", path, "-rule-sets", filepath.Join(dir, "rules"))
			require.Equal(t, 1, code, "stdout %q, stderr %q", stdout, stderr)
			require.Empty(t, stdout, "exit %d, stderr %q", code, stderr)
			require.Contains(t, stderr, "requires firewall.backend: nftables")
			_, err := os.Stat(filepath.Join(dir, "rules"))
			require.ErrorIs(t, err, os.ErrNotExist, "read-only command touched rule-set directory")
		})
	}
}

func TestNFTVerifyRejectsZeroEligibleIngress(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte("firewall: {backend: nftables}\n"), 0o600))
	// No command runner is needed: the compiled plan already proves that
	// installed hooks could not admit LAN traffic.
	t.Setenv("PATH", dir)
	err := inspectNFT(t.Context(), path, filepath.Join(dir, "arp"), filepath.Join(dir, "rules"), true,
		func(*model.Config) (topology.Topology, error) {
			return topology.Topology{Ingress: topology.IngressSelection{Interfaces: []string{}}}, nil
		})
	require.ErrorContains(t, err, "no eligible LAN ingress", "verify with zero eligible interfaces")
}

func TestNativeDryRunEmitsRawBatchToEOF(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte("firewall: {backend: nftables}\n"), 0o600))
	out, err := dryRunOutput(path, filepath.Join(dir, "arp"), filepath.Join(dir, "rules"), false,
		func(*model.Config) (topology.Topology, error) { return topology.Topology{}, nil })
	require.NoError(t, err)
	var got strings.Builder
	require.NoError(t, writeDryRun(&got, out, dir, "", false))
	before, batch, found := strings.Cut(got.String(), "# nft -f -\n")
	require.True(t, found, "invalid native dry-run framing:\n%s", got.String())
	require.Empty(t, before, "invalid native dry-run framing:\n%s", got.String())
	require.True(t, strings.HasPrefix(batch, "create table ip keenproxy "), "invalid native dry-run framing:\n%s", got.String())
	require.Contains(t, batch, "hook prerouting priority -99;", "missing hook priority")
	require.Contains(t, batch, "hook prerouting priority -98;", "missing hook priority")
	require.Contains(t, batch, "hook forward priority -5;", "missing hook priority")
	require.NotContains(t, batch, "iptables")
	require.True(t, strings.HasSuffix(batch, "\n"), "invalid native dry-run framing:\n%s", got.String())
}

func TestDryRunPreservesRoutingAcrossConfigMigration(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	raw := []byte(`schema_version: 1
groups:
  - name: Block
    target: block
    entries: [blocked.example]
  - name: Direct
    target: direct
    entries: [work.example, 198.51.100.0/24, excluded.example]
    disabled_entries: [excluded.example]
`)
	require.NoError(t, os.WriteFile(path, raw, 0o600))
	dryRun := func() compile.Output {
		t.Helper()
		out, err := dryRunOutput(path, filepath.Join(dir, "arp"), filepath.Join(dir, "rule-sets"), false, func(*model.Config) (topology.Topology, error) {
			return topology.Topology{}, nil
		})
		require.NoError(t, err)
		return out
	}
	before := dryRun()
	got, err := os.ReadFile(path)
	require.NoError(t, err, "read-only dry-run changed the legacy configuration")
	require.Equal(t, string(raw), string(got), "read-only dry-run changed the legacy configuration")
	require.NoError(t, configstore.Migrate(path))
	require.Equal(t, before, dryRun(), "disk migration changed the compiled routing or firewall configuration")
}

func TestDryRunReportsProtectedPrefixReadFailure(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")
	require.NoError(t, os.WriteFile(configPath, []byte("{}\n"), 0o600))
	readErr := errors.New("route feed unavailable")
	_, err := dryRunOutput(configPath, filepath.Join(dir, "arp"), filepath.Join(dir, "rule-sets"), true, func(*model.Config) (topology.Topology, error) {
		return topology.Topology{}, readErr
	})
	require.ErrorIs(t, err, readErr, "dry-run must propagate protected prefix read failures")

	_, err = dryRunOutput(configPath, filepath.Join(dir, "arp"), filepath.Join(dir, "rule-sets"), true, func(*model.Config) (topology.Topology, error) {
		return topology.Topology{ScopeUnavailable: "configured DNS address is not present"}, nil
	})
	require.ErrorContains(t, err, "configured DNS address is not present", "dry-run did not reject unavailable scope")

	_, err = dryRunOutput(configPath, "", dir, false, func(*model.Config) (topology.Topology, error) {
		return topology.Topology{ScopeCarrierConflict: true, ScopeUnavailable: "carrier tun-fixture is a WAN"}, nil
	})
	require.ErrorContains(t, err, "WAN", "dry-run must explain the WAN conflict without naming the carrier")
	require.NotContains(t, err.Error(), "tun-fixture", "dry-run must explain the WAN conflict without naming the carrier")
}

func TestDryRunRejectsUnverifiedRouterVPNForDNS(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	cfg := &model.Config{Connections: []model.Connection{{
		ID: "local", Name: "Local", Type: model.ConnSingBox,
		Outbound: map[string]any{"type": "direct", "bind_interface": "lo"},
	}}}
	cfg.Defaults()
	cfg.DNS.Route, cfg.DNS.Connection = "connection", "local"
	cfg.DNS.Upstreams = []string{"tls://192.0.2.53"}
	require.NoError(t, configstore.Save(path, cfg))
	_, err := dryRunOutput(path, "", dir, true, func(*model.Config) (topology.Topology, error) {
		return topology.Topology{}, nil
	})
	require.ErrorContains(t, err, "not a verified outbound VPN", "dry-run accepted a non-VPN DNS interface")
}

func TestDryRunPreservesUnassignedDirectSource(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	const address = "192.0.2.78"
	raw := []byte("networks: [{name: LAN, cidr: 198.51.100.0/24, mode: split, direct_source_ipv4: " + address + "}]\n")
	require.NoError(t, os.WriteFile(path, raw, 0o600))
	readTopology := func(*model.Config) (topology.Topology, error) {
		return topology.Topology{}, nil
	}
	for _, sensitive := range []bool{false, true} {
		out, err := dryRunOutput(path, "", dir, sensitive, readTopology)
		require.NoError(t, err, "dry-run sensitive=%v rejected a saved binding", sensitive)
		var plan struct {
			Outbounds []map[string]any `json:"outbounds"`
		}
		require.NoError(t, json.Unmarshal(out.SingBox, &plan))
		require.True(t, slices.ContainsFunc(plan.Outbounds, func(o map[string]any) bool {
			return o["type"] == "direct" && o["inet4_bind_address"] == address
		}), "dry-run sensitive=%v dropped the saved Direct source", sensitive)
	}
	got, err := os.ReadFile(path)
	require.NoError(t, err, "dry-run modified configuration")
	require.Equal(t, string(raw), string(got), "dry-run modified configuration")
	invalid := strings.Replace(string(raw), address, "not-an-ip", 1)
	require.NoError(t, os.WriteFile(path, []byte(invalid), 0o600))
	_, err = dryRunOutput(path, "", dir, false, readTopology)
	require.Error(t, err, "dry-run accepted a malformed Direct source")
}
