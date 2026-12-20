package daemon

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const memoryMiB = 1024 * 1024

// gateRunner isolates firewall effects and can fail activation.
type gateRunner struct {
	fail bool
}

func (g *gateRunner) Run(_ context.Context, _, name string, args ...string) error {
	if g.fail && name == "iptables-restore" {
		return errors.New("iptables failed")
	}
	// No rules are installed by this fake; deletion must report that none remain.
	for _, arg := range args {
		if arg == "-D" {
			return &exec.ExitError{Stderr: []byte("Bad rule (does a matching rule exist in that chain?)")}
		}
	}
	return nil
}

// These tests change the process-wide Go memory limit and must not run in parallel.
func holdMemoryLimit(t *testing.T) {
	t.Helper()
	before := debug.SetMemoryLimit(-1)
	t.Cleanup(func() { debug.SetMemoryLimit(before) })
}

func requireLimit(t *testing.T, want int64) {
	t.Helper()
	require.Equal(t, want, debug.SetMemoryLimit(-1), "memory limit bytes")
}

func freeTCPPort(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return uint16(port)
}

func freeRedirectTCPPort(t *testing.T) uint16 {
	t.Helper()
	base, sockets := testutil.ReserveTCPRange(t, 32)
	testutil.CloseTCPRange(sockets)
	return uint16(base)
}

func quietConfig(t *testing.T) *model.Config {
	t.Helper()
	cfg := &model.Config{}
	cfg.Defaults()
	cfg.DNS.Listen = "127.0.0.1:0"
	cfg.Intercept.TCPPort = freeRedirectTCPPort(t)
	for i := range cfg.GeoIP.Databases {
		cfg.GeoIP.Databases[i].Enabled = false
	}
	return cfg
}

func newMemoryDaemon(t *testing.T, path string, run netfilter.Runner) *Daemon {
	t.Helper()
	d := New(Options{
		ConfigPath:    path,
		RuleSetDir:    t.TempDir(),
		ARPPath:       filepath.Join(t.TempDir(), "arp"),
		Firewall:      &netfilter.Firewall{Run: run, IPTables: "iptables", Restore: "iptables-restore"},
		Log:           slog.New(slog.NewTextHandler(io.Discard, nil)),
		WatchInterval: time.Hour,
		DeviceNames: func(context.Context, map[string]netip.Addr) map[string]devices.Name {
			return nil
		},
		SingBoxLog: os.DevNull,
	})
	// Unit fixtures use synthetic interface names; keep them eligible unless a
	// test installs its own topology snapshot.
	d.readTopology = func(cfg *model.Config) (topology.Topology, error) {
		return topology.Topology{Ingress: topology.IngressSelection{Interfaces: cfg.LAN.IngressInterfaces()}}, nil
	}
	return d
}

// Run owns shutdown; register cancellation and joining before starting its goroutine.
func startMemoryDaemon(t *testing.T, path string, runner netfilter.Runner, want int64) (*Daemon, func()) {
	t.Helper()
	d := newMemoryDaemon(t, path, runner)
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	stop := sync.OnceFunc(func() { stopDaemon(t, cancel, errc) })
	t.Cleanup(stop)
	go func() {
		defer close(errc)
		errc <- d.Run(ctx)
	}()
	waitStarted(t, d, errc, want)
	return d, stop
}

// savedConfigDir returns a private directory for configuration fixtures.
// testing.TempDir follows the process umask, so a group-writable result would
// make the autoload marker checks reject an otherwise valid fixture.
func savedConfigDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o700))
	return dir
}

func writeSavedConfig(t *testing.T, cfg *model.Config) string {
	t.Helper()
	raw, err := cfg.Marshal()
	require.NoError(t, err)
	path := filepath.Join(savedConfigDir(t), "config.yaml")
	require.NoError(t, os.WriteFile(path, raw, 0o600))
	return path
}

func lastAudit(t *testing.T, d *Daemon, text string) string {
	t.Helper()
	page := d.Journal(journal.Audit).Find(journal.Query{Text: text}, nil)
	require.NotEmpty(t, page.Entries, "audit missing %q", text)
	return page.Entries[0].Details
}

func waitStarted(t *testing.T, d *Daemon, errc <-chan error, want int64) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	var dns string
	for time.Now().Before(deadline) {
		select {
		case err := <-errc:
			require.Failf(t, "daemon stopped early", "daemon stopped before the memory limit was applied: %v", err)
		default:
		}
		dns = d.Status(context.Background()).DNS
		if dns != "" && debug.SetMemoryLimit(-1) == want {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	require.Failf(t, "startup timeout", "startup limit = %d, want %d, dns %q", debug.SetMemoryLimit(-1), want, dns)
}

func stopDaemon(t *testing.T, cancel context.CancelFunc, errc <-chan error) {
	t.Helper()
	cancel()
	select {
	case err := <-errc:
		require.NoError(t, err)
	case <-time.After(15 * time.Second):
		require.Fail(t, "daemon did not stop")
	}
}

// Saved recommendations become exact byte limits at startup and Apply, clearing
// restores the pre-daemon runtime limit, and a memory-only change does not restart the core.
func TestMemoryLimitStartupApplyAndClear(t *testing.T) {
	holdMemoryLimit(t)
	baseline := int64(300) * memoryMiB
	debug.SetMemoryLimit(baseline)

	path := filepath.Join(t.TempDir(), "config.yaml")
	gate := &gateRunner{}
	d := newMemoryDaemon(t, path, gate)
	closeInitial := sync.OnceFunc(d.shutdown)
	t.Cleanup(closeInitial)
	cfg := quietConfig(t)
	cfg.System.MemoryLimitMiB = new(model.MemoryLimitMiB(400))
	require.NoError(t, d.Apply(context.Background(), cfg), "apply 400")
	requireLimit(t, 400*memoryMiB)
	require.True(t, d.planOn, "successful activation did not commit the firewall plan")
	require.False(t, d.planPending, "successful activation did not commit the firewall plan")

	blocked := t.TempDir()
	d.opt.ConfigPath = blocked
	unsaved := d.Config()
	unsaved.System.MemoryLimitMiB = new(model.MemoryLimitMiB(250))
	err := d.Apply(context.Background(), unsaved)
	require.ErrorIs(t, err, ErrConfigNotSaved, "applied-but-unsaved")
	requireLimit(t, 250*memoryMiB)
	saved, err := configstore.Load(path)
	require.NoError(t, err, "unsaved apply changed the file: %+v", saved)
	require.NotNil(t, saved.System.MemoryLimitMiB, "unsaved apply changed the file: %+v", saved)
	require.Equal(t, model.MemoryLimitMiB(400), *saved.System.MemoryLimitMiB, "unsaved apply changed the file: %+v", saved)

	closeInitial()
	requireLimit(t, baseline)

	d, stop := startMemoryDaemon(t, path, gate, 400*memoryMiB)

	lower := d.Config()
	lower.System.MemoryLimitMiB = new(model.MemoryLimitMiB(250))
	require.NoError(t, d.Apply(context.Background(), lower), "apply 250")
	requireLimit(t, 250*memoryMiB)
	require.False(t, d.apply.coreRestarted, "memory-only apply restarted the core")
	details := lastAudit(t, d, "Apply configuration")
	require.Contains(t, details, "400 → 250", "audit")
	require.Contains(t, details, "core not restarted", "audit")

	for _, bad := range []int64{0, -1, 8796093022208} {
		rejected := d.Config()
		rejected.System.MemoryLimitMiB = new(model.MemoryLimitMiB(bad))
		require.Error(t, d.Apply(context.Background(), rejected), "invalid limit %d accepted", bad)
		requireLimit(t, 250*memoryMiB)
		got := d.Config().System.MemoryLimitMiB
		require.NotNil(t, got, "invalid apply replaced the saved limit with %v", got)
		require.Equal(t, model.MemoryLimitMiB(250), *got, "invalid apply replaced the saved limit")
	}

	gate.fail = true
	failed := d.Config()
	failed.System.MemoryLimitMiB = new(model.MemoryLimitMiB(400))
	require.Error(t, d.Apply(context.Background(), failed), "activation failure was accepted")
	requireLimit(t, 250*memoryMiB)
	d.mu.Lock()
	pending, installed := d.planPending, d.planOn
	d.mu.Unlock()
	require.True(t, pending, "failed activation and rollback did not leave the firewall plan pending")
	require.False(t, installed, "failed activation and rollback did not leave the firewall plan pending")
	require.Contains(t, lastAudit(t, d, "Configuration apply failed"), "rollback also failed", "activation rollback audit")
	gate.fail = false

	cleared := d.Config()
	cleared.System.MemoryLimitMiB = nil
	require.NoError(t, d.Apply(context.Background(), cleared), "clear")
	requireLimit(t, baseline)
	d.mu.Lock()
	pending, installed = d.planPending, d.planOn
	d.mu.Unlock()
	require.False(t, pending, "successful apply did not commit the pending firewall plan")
	require.True(t, installed, "successful apply did not commit the pending firewall plan")
	require.False(t, d.apply.coreRestarted, "clearing the memory limit restarted the core")
	require.Contains(t, lastAudit(t, d, "memory limit cleared"), "core not restarted", "clear audit")
	reloaded, err := configstore.Load(path)
	require.NoError(t, err, "clear was not saved: %+v", reloaded)
	require.Nil(t, reloaded.System.MemoryLimitMiB, "clear was not saved: %+v", reloaded)
	stop()
	requireLimit(t, baseline)
}

func TestProtectedApplyRestoresStagedMemoryLimitOnGuardFailure(t *testing.T) {
	holdMemoryLimit(t)
	const prior, candidateMiB = 300 * memoryMiB, 400
	debug.SetMemoryLimit(prior)

	guardFailure := errors.New("synthetic scope guard failure")
	var observed int64
	runner := scopeRefreshRunnerFunc(func(_ context.Context, input, name string, _ ...string) error {
		assert.Equal(t, "nft", name, "unexpected command at scope guard")
		assert.Contains(t, input, "th dport 53 drop", "unexpected command at scope guard: %s", name)
		observed = debug.SetMemoryLimit(-1)
		return guardFailure
	})
	d := newMemoryDaemon(t, "", runner)
	t.Cleanup(d.shutdown)
	d.cfg = scopeRecoveryConfig(t, 10594)
	topology := topology.Topology{
		Ingress: topology.IngressSelection{Interfaces: d.cfg.LAN.IngressInterfaces()}, ScopeIfIndex: 2,
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	accepted, err := d.compileConfigLocked(d.cfg, topology, ndmsRouting{})
	require.NoError(t, err)
	d.installedScope, d.scopeBoundIfIndex = accepted.Plan, topology.ScopeIfIndex
	topology.ScopeIfIndex++
	candidate := *d.cfg
	candidate.System.MemoryLimitMiB = new(model.MemoryLimitMiB(candidateMiB))

	// Call the protected boundary directly, before rollback or cleanup can restore the limit.
	err = d.applyProtectedLocked(t.Context(), &candidate, topology, ndmsRouting{}, false)
	require.ErrorIs(t, err, guardFailure, "protected Apply did not reach scope guard")
	assert.Equal(t, int64(candidateMiB*memoryMiB), observed, "memory limit at scope guard")
	requireLimit(t, prior)
	assert.Equal(t, int64(prior), d.apply.memoryActive, "accepted memory limit")
}

// A failed start must not leave the saved recommendation installed in the process.
func TestMemoryLimitStartFailureRestoresBaseline(t *testing.T) {
	holdMemoryLimit(t)
	baseline := int64(300) * memoryMiB
	debug.SetMemoryLimit(baseline)
	cfg := quietConfig(t)
	cfg.GeoIP.Databases[0].Enabled = true // The fixture has no downloaded database.
	cfg.System.MemoryLimitMiB = new(model.MemoryLimitMiB(400))
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), &gateRunner{fail: true})
	var logs bytes.Buffer
	d.log = slog.New(slog.NewTextHandler(&logs, nil))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	err := d.Run(ctx)
	require.ErrorContains(t, err, "interception rules", "start failure")
	remaining := logs.String()
	for _, phase := range []struct{ name, ok string }{
		{`"geo databases"`, "false"},
		{`"compile configuration"`, "true"},
		{`"publish rule sets"`, "true"},
		{`"sing-box apply"`, "true"},
		{`"DNS listener"`, "true"},
		{"firewall", "false"},
	} {
		_, after, found := strings.Cut(remaining, `"startup phase finished" phase=`+phase.name+` elapsed_ms=`)
		result, rest, _ := strings.Cut(after, "\n")
		require.True(t, found, "wrong startup result for phase %s in:\n%s", phase.name, &logs)
		require.True(t, strings.HasSuffix(result, " ok="+phase.ok), "wrong startup result for phase %s in:\n%s", phase.name, &logs)
		remaining = rest
	}
	require.Contains(t, logs.String(), `"startup phase started" phase=firewall`, "failed firewall phase must record its start:\n%s", &logs)
	require.NotContains(t, logs.String(), `msg="keenProxy started"`, "failed firewall phase must not report readiness:\n%s", &logs)
	requireLimit(t, baseline)
}

// GOMEMLIMIT is captured at daemon initialization and restored when the override is cleared.
func TestMemoryLimitInheritsExternalGOMEMLIMIT(t *testing.T) {
	if os.Getenv("KEENPROXY_MEMORY_CHILD") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestMemoryLimitInheritsExternalGOMEMLIMIT$")
		cmd.Env = append(os.Environ(), "KEENPROXY_MEMORY_CHILD=1", "GOMEMLIMIT=293601280")
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "child:\n%s", out)
		return
	}
	require.Equal(t, int64(293601280), debug.SetMemoryLimit(-1), "GOMEMLIMIT not visible to the runtime")
	cfg := quietConfig(t)
	path := writeSavedConfig(t, cfg)
	d, stop := startMemoryDaemon(t, path, &gateRunner{}, 293601280)

	next := d.Config()
	next.System.MemoryLimitMiB = new(model.MemoryLimitMiB(400))
	require.NoError(t, d.Apply(context.Background(), next), "apply")
	requireLimit(t, 400*memoryMiB)
	cleared := d.Config()
	cleared.System.MemoryLimitMiB = nil
	require.NoError(t, d.Apply(context.Background(), cleared), "clear")
	requireLimit(t, 293601280)
	stop()
}

// The built-in budget applies only when no startup limit was provided; clearing
// restores that choice while shutdown still restores the original process state.
func TestMemoryLimitDefaultAndExplicitOff(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  string
		want int64
	}{
		{"default", "", 805306368},
		{"explicit_off", "off", math.MaxInt64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			holdMemoryLimit(t)
			t.Setenv("GOMEMLIMIT", tc.env)
			debug.SetMemoryLimit(math.MaxInt64)
			cfg := quietConfig(t)
			d, stop := startMemoryDaemon(t, writeSavedConfig(t, cfg), &gateRunner{}, tc.want)
			requireLimit(t, tc.want)

			explicit := d.Config()
			explicit.System.MemoryLimitMiB = new(model.MemoryLimitMiB(400))
			require.NoError(t, d.Apply(context.Background(), explicit))
			requireLimit(t, 419430400)
			cleared := d.Config()
			cleared.System.MemoryLimitMiB = nil
			require.NoError(t, d.Apply(context.Background(), cleared))
			requireLimit(t, tc.want)
			require.False(t, d.apply.coreRestarted, "clearing the override restarted the core")
			stop()
			requireLimit(t, math.MaxInt64)
		})
	}
}
