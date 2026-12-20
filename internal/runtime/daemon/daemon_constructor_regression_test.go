package daemon

import (
	"context"
	"io"
	"log/slog"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"runtime/debug"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDaemonConstructorRegression(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		setConstructorMemoryLimit(t, "", math.MaxInt64)
		d := New(Options{})
		checkConstructorMemory(t, d, math.MaxInt64, 805306368)
		assert.Equal(t, 30*time.Second, d.opt.WatchInterval, "default watchdog interval")
		assert.Same(t, slog.Default(), d.log, "daemon did not select the default logger")
		assert.NotNil(t, d.opt.DeviceNames, "default device name lookup was not registered")
		assert.Equal(t, "/opt/var/lib/keenproxy/rule-sets", d.opt.RuleSetDir, "default rule-set directory")
		assert.Equal(t, "/opt/var/lib/keenproxy/rule-sets/native", d.nativeSRSDir, "default native rule-set directory")
		assert.Equal(t, "/opt/var/lib/keenproxy/fake-ip.db", d.eng.FakeIPRuntime.Path, "default FakeIP database path")
		for _, kind := range []journal.Kind{journal.Routes, journal.Audit, journal.System} {
			assert.NotNil(t, d.Journal(kind), "missing default %s journal", kind)
		}
		checkConstructorConnectionError(t, d, d.Journal(journal.System))
	})

	t.Run("supplied", func(t *testing.T) {
		const limit = 384 * 1024 * 1024
		setConstructorMemoryLimit(t, "", limit)
		dir := t.TempDir()
		system := journal.NewSet("")[journal.System]
		journals := journal.Set{journal.System: system}
		log := slog.New(slog.NewTextHandler(io.Discard, nil))
		cfg := &model.Config{}
		fw := &netfilter.Firewall{}
		const mac = "02:00:00:00:00:01"
		d := New(Options{
			InitialConfig: cfg, Firewall: fw, Log: log, Journals: journals,
			ConfigPath: filepath.Join(dir, "config.yaml"), RuleSetDir: filepath.Join(dir, "rules"),
			WatchInterval: 7 * time.Second, SingBoxLog: filepath.Join(dir, "sing-box.log"),
			DeviceNames: func(context.Context, map[string]netip.Addr) map[string]devices.Name {
				return map[string]devices.Name{mac: {Hostname: "synthetic-client"}}
			},
		})
		checkConstructorMemory(t, d, limit, limit)
		assert.Same(t, cfg, d.opt.InitialConfig, "constructor replaced caller-supplied initial config")
		assert.Same(t, fw, d.opt.Firewall, "constructor replaced caller-supplied firewall")
		assert.Same(t, log, d.log, "constructor replaced caller-supplied logger")
		assert.Equal(t, 7*time.Second, d.opt.WatchInterval, "supplied watchdog interval")
		assert.Equal(t, filepath.Join(dir, "rules"), d.opt.RuleSetDir, "supplied rule-set directory")
		assert.Equal(t, filepath.Join(dir, "config.yaml.native-srs"), d.nativeSRSDir, "native assets did not follow configuration")
		assert.Equal(t, filepath.Join(dir, "config.yaml.fake-ip.db"), d.eng.FakeIPRuntime.Path, "FakeIP database did not follow configuration")
		assert.Equal(t, filepath.Join(dir, "sing-box.log"), d.eng.LogOutput, "engine log path")
		require.NotNil(t, d.opt.DeviceNames, "constructor discarded the supplied name lookup")
		// If defaulting mistakenly replaces the fake, cancellation stops the
		// production lookup before any platform check or discovery.
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		assert.Equal(t, "synthetic-client", d.opt.DeviceNames(ctx, nil)[mac].Hostname, "supplied name lookup")
		audit := journal.NewSet("")[journal.Audit]
		journals[journal.Audit] = audit
		assert.Same(t, audit, d.Journal(journal.Audit), "daemon no longer shares the supplied journal set")
		checkConstructorConnectionError(t, d, system)
	})

	t.Run("explicit_off_without_system_journal", func(t *testing.T) {
		setConstructorMemoryLimit(t, "off", math.MaxInt64)
		dir := t.TempDir()
		d := New(Options{Journals: journal.Set{}, RuleSetDir: filepath.Join(dir, "rules")})
		checkConstructorMemory(t, d, math.MaxInt64, math.MaxInt64)
		assert.Nil(t, d.Journal(journal.System), "an explicitly empty journal set gained a system journal")
		assert.Nil(t, d.eng.OnConnectionError, "an explicitly empty journal set gained a connection error callback")
		assert.Equal(t, filepath.Join(dir, "rules", "native"), d.nativeSRSDir, "native assets did not follow the supplied rule-set directory")
	})
}

func setConstructorMemoryLimit(t *testing.T, env string, limit int64) {
	t.Helper()
	t.Setenv("GOMEMLIMIT", env)
	if env == "" {
		require.NoError(t, os.Unsetenv("GOMEMLIMIT"))
	}
	previous := debug.SetMemoryLimit(limit)
	t.Cleanup(func() { debug.SetMemoryLimit(previous) })
}

func checkConstructorMemory(t *testing.T, d *Daemon, baseline, fallback int64) {
	t.Helper()
	// Read the staged budget without starting the daemon or applying a policy.
	assert.Equal(t, baseline, d.apply.memoryBaseline, "memory baseline")
	assert.Equal(t, baseline, d.apply.memoryActive, "memory active")
	assert.Equal(t, fallback, d.apply.memoryDefault, "memory default")
	requireLimit(t, baseline)
}

func checkConstructorConnectionError(t *testing.T, d *Daemon, system *journal.Journal) {
	t.Helper()
	require.NotNil(t, system, "system journal connection error callback was not wired")
	require.NotNil(t, d.eng.OnConnectionError, "system journal connection error callback was not wired")
	d.eng.OnConnectionError(netip.MustParseAddr("192.0.2.10"), "synthetic connection failure")
	entries := system.Find(journal.Query{}, nil).Entries
	if assert.Len(t, entries, 1, "system journal did not record the engine error: %+v", entries) {
		assert.Equal(t, "sing-box", entries[0].Source, "system journal entry source")
		assert.Contains(t, entries[0].Message, "synthetic connection failure", "system journal entry message")
	}
}
