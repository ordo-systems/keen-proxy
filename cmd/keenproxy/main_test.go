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
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/demo"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
)

func TestStartupStateRequiresAnActiveDaemonOrAPIBindWhenParked(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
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
			if (err != nil) != tc.listenFail || called == tc.listenFail {
				t.Fatalf("serveAPI: error = %v, listening callback called = %t", err, called)
			}
			if tc.listenFail {
				if tc.mode != "active" {
					cancel()
				}
				publishStartupState(ctx, state, listening, path, log)
			}
			got, err := os.ReadFile(path)
			if tc.mode == "active" || (tc.mode == "management-only" && !tc.listenFail) {
				if want := fmt.Sprintf("%s %d\n", tc.mode, os.Getpid()); err != nil || string(got) != want {
					t.Fatalf("startup state = %q, %v; want %q", got, err, want)
				}
			} else if !os.IsNotExist(err) {
				t.Fatalf("unexpected startup state = %q, %v", got, err)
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
		t.Fatal("publishStartupState did not receive the parked handoff")
	}

	cancel()

	select {
	case <-done:
	case <-watchdog.C:
		t.Fatal("publishStartupState did not return after cancellation")
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("startup marker Lstat = %v, want os.ErrNotExist", err)
	}
}

func TestNewAPITokenIsNotLogged(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	cfg := &model.Config{}
	cfg.API.Listen = occupied.Addr().String()
	cfg.API.TokenFile = filepath.Join(t.TempDir(), "token")
	var logs strings.Builder
	log := slog.New(slog.NewTextHandler(&logs, nil))
	// Token creation runs before bind. A held port exercises that branch
	// without starting an HTTP server.
	if err := serveAPI(t.Context(), cfg.API, demo.New(cfg), nil, log, nil); err == nil {
		t.Fatal("occupied API listener unexpectedly started")
	}
	raw, err := os.ReadFile(cfg.API.TokenFile)
	if err != nil {
		t.Fatal(err)
	}
	token := strings.TrimSpace(string(raw))
	if token == "" || !strings.Contains(logs.String(), "login token created") {
		t.Fatal("token creation did not complete")
	}
	if strings.Contains(logs.String(), token) {
		t.Fatal("login token was logged")
	}
}

func TestDryRunPropagatesProtectedPrefixes(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")
	raw := []byte("dns: {upstreams: [\"https://1.1.1.1/dns-query\"]}\n" +
		"networks:\n  - {name: Home, cidr: 192.168.7.0/24, mode: split, target: direct}\n")
	if err := os.WriteFile(configPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	protected := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.7/32")}
	out, err := dryRunOutput(configPath, filepath.Join(dir, "arp"), filepath.Join(dir, "rule-sets"), false, func(*model.Config) (netfilter.Topology, error) {
		return netfilter.Topology{ProtectedPrefixes: protected}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(out.Plan.ProtectedPrefixes, protected) {
		t.Fatalf("ProtectedPrefixes = %v, want %v", out.Plan.ProtectedPrefixes, protected)
	}
	rules := out.Plan.Render()
	for _, prefix := range protected {
		if !strings.Contains(rules, "-d "+prefix.String()+" -j RETURN") {
			t.Errorf("dry-run plan lost protected destination %s:\n%s", prefix, rules)
		}
	}

	const profile = "synthetic-connection-secret"
	const ruleSet = "synthetic-private-rule-set"
	out.SingBox = []byte(profile)
	out.RuleSets = map[string][]byte{"clients.json": []byte(ruleSet)}
	for _, sensitive := range []bool{false, true} {
		var got strings.Builder
		writeDryRun(&got, out, t.TempDir(), sensitive)
		text := got.String()
		if strings.Contains(text, profile) != sensitive || strings.Contains(text, ruleSet) != sensitive ||
			!strings.Contains(text, "# jumps\niptables") {
			t.Fatalf("unexpected dry-run output (sensitive=%t): %q", sensitive, text)
		}
	}
}

func TestNFTCLIReadOnlyModesRejectLegacyConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"-check-nft", "-verify-nft"} {
		t.Run(mode, func(t *testing.T) {
			stdout, stderr, code := runKeenproxy(t, mode, "-config", path, "-rule-sets", filepath.Join(dir, "rules"))
			if code != 1 || stdout != "" || !strings.Contains(stderr, "requires firewall.backend: nftables") {
				t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
			}
			if _, err := os.Stat(filepath.Join(dir, "rules")); !os.IsNotExist(err) {
				t.Fatalf("read-only command touched rule-set directory: %v", err)
			}
		})
	}
}

func TestNFTVerifyRejectsZeroEligibleIngress(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("firewall: {backend: nftables}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// No command runner is needed: the compiled plan already proves that
	// installed hooks could not admit LAN traffic.
	t.Setenv("PATH", dir)
	err := inspectNFT(t.Context(), path, filepath.Join(dir, "arp"), filepath.Join(dir, "rules"), true,
		func(*model.Config) (netfilter.Topology, error) {
			return netfilter.Topology{Ingress: netfilter.IngressSelection{Interfaces: []string{}}}, nil
		})
	if err == nil || !strings.Contains(err.Error(), "no eligible LAN ingress") {
		t.Fatalf("verify with zero eligible interfaces: %v", err)
	}
}

func TestNativeDryRunEmitsRawBatchToEOF(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("firewall: {backend: nftables}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := dryRunOutput(path, filepath.Join(dir, "arp"), filepath.Join(dir, "rules"), false,
		func(*model.Config) (netfilter.Topology, error) { return netfilter.Topology{}, nil })
	if err != nil {
		t.Fatal(err)
	}
	var got strings.Builder
	if err := writeDryRun(&got, out, dir, false); err != nil {
		t.Fatal(err)
	}
	before, batch, found := strings.Cut(got.String(), "# nft -f -\n")
	if !found || before != "" || !strings.HasPrefix(batch, "create table ip keenproxy ") ||
		!strings.Contains(batch, "hook prerouting priority -99;") ||
		!strings.Contains(batch, "hook prerouting priority -98;") ||
		!strings.Contains(batch, "hook forward priority -5;") ||
		strings.Contains(batch, "iptables") || !strings.HasSuffix(batch, "\n") {
		t.Fatalf("invalid native dry-run framing or missing hook priorities:\n%s", got.String())
	}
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
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	dryRun := func() compile.Output {
		t.Helper()
		out, err := dryRunOutput(path, filepath.Join(dir, "arp"), filepath.Join(dir, "rule-sets"), false, func(*model.Config) (netfilter.Topology, error) {
			return netfilter.Topology{}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	before := dryRun()
	if got, err := os.ReadFile(path); err != nil || string(got) != string(raw) {
		t.Fatalf("read-only dry-run changed the legacy configuration: %q, %v", got, err)
	}
	if err := configstore.Migrate(path); err != nil {
		t.Fatal(err)
	}
	if after := dryRun(); !reflect.DeepEqual(before, after) {
		t.Fatal("disk migration changed the compiled routing or firewall configuration")
	}
}

func TestDryRunReportsProtectedPrefixReadFailure(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(configPath, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	readErr := errors.New("route feed unavailable")
	_, err := dryRunOutput(configPath, filepath.Join(dir, "arp"), filepath.Join(dir, "rule-sets"), true, func(*model.Config) (netfilter.Topology, error) {
		return netfilter.Topology{}, readErr
	})
	if !errors.Is(err, readErr) {
		t.Fatalf("dry-run must propagate protected prefix read failures: %v", err)
	}

	_, err = dryRunOutput(configPath, filepath.Join(dir, "arp"), filepath.Join(dir, "rule-sets"), true, func(*model.Config) (netfilter.Topology, error) {
		return netfilter.Topology{ScopeUnavailable: "configured DNS address is not present"}, nil
	})
	if err == nil || !strings.Contains(err.Error(), "configured DNS address is not present") {
		t.Fatalf("dry-run did not reject unavailable scope: %v", err)
	}

	_, err = dryRunOutput(configPath, "", dir, false, func(*model.Config) (netfilter.Topology, error) {
		return netfilter.Topology{ScopeCarrierConflict: true, ScopeUnavailable: "carrier tun-fixture is a WAN"}, nil
	})
	if err == nil || !strings.Contains(err.Error(), "WAN") || strings.Contains(err.Error(), "tun-fixture") {
		t.Fatalf("dry-run must explain the WAN conflict without naming the carrier: %v", err)
	}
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
	if err := configstore.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	_, err := dryRunOutput(path, "", dir, true, func(*model.Config) (netfilter.Topology, error) {
		return netfilter.Topology{}, nil
	})
	if err == nil || !strings.Contains(err.Error(), "not a verified outbound VPN") {
		t.Fatalf("dry-run accepted a non-VPN DNS interface: %v", err)
	}
}

func TestDryRunPreservesUnassignedDirectSource(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	const address = "192.0.2.78"
	raw := []byte("networks: [{name: LAN, cidr: 198.51.100.0/24, mode: split, direct_source_ipv4: " + address + "}]\n")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	readTopology := func(*model.Config) (netfilter.Topology, error) {
		return netfilter.Topology{}, nil
	}
	for _, sensitive := range []bool{false, true} {
		out, err := dryRunOutput(path, "", dir, sensitive, readTopology)
		if err != nil {
			t.Fatalf("dry-run sensitive=%v rejected a saved binding: %v", sensitive, err)
		}
		var plan struct {
			Outbounds []map[string]any `json:"outbounds"`
		}
		if err := json.Unmarshal(out.SingBox, &plan); err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(plan.Outbounds, func(o map[string]any) bool {
			return o["type"] == "direct" && o["inet4_bind_address"] == address
		}) {
			t.Fatalf("dry-run sensitive=%v dropped the saved Direct source", sensitive)
		}
	}
	if got, err := os.ReadFile(path); err != nil || string(raw) != string(got) {
		t.Fatalf("dry-run modified configuration: %q, %v", got, err)
	}
	invalid := strings.Replace(string(raw), address, "not-an-ip", 1)
	if err := os.WriteFile(path, []byte(invalid), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := dryRunOutput(path, "", dir, false, readTopology); err == nil {
		t.Fatal("dry-run accepted a malformed Direct source")
	}
}
