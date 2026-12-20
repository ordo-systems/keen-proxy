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
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
)

func TestDaemonConstructorRegression(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		setConstructorMemoryLimit(t, "", math.MaxInt64)
		d := New(Options{})
		checkConstructorMemory(t, d, math.MaxInt64, 805306368)
		if got := d.opt.WatchInterval; got != 30*time.Second {
			t.Errorf("default watchdog interval = %s, want 30s", got)
		}
		if d.log != slog.Default() {
			t.Error("daemon did not select the default logger")
		}
		if d.opt.DeviceNames == nil {
			t.Error("default device name lookup was not registered")
		}
		if got := d.opt.RuleSetDir; got != "/opt/var/lib/keenproxy/rule-sets" {
			t.Errorf("default rule-set directory = %q", got)
		}
		if got := d.nativeSRSDir; got != "/opt/var/lib/keenproxy/rule-sets/native" {
			t.Errorf("default native rule-set directory = %q", got)
		}
		if got := d.eng.FakeIPRuntime.Path; got != "/opt/var/lib/keenproxy/fake-ip.db" {
			t.Errorf("default FakeIP database path = %q", got)
		}
		for _, kind := range []journal.Kind{journal.Routes, journal.Audit, journal.System} {
			if d.Journal(kind) == nil {
				t.Errorf("missing default %s journal", kind)
			}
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
		if d.opt.InitialConfig != cfg || d.opt.Firewall != fw || d.log != log {
			t.Error("constructor replaced a caller-supplied dependency")
		}
		if got := d.opt.WatchInterval; got != 7*time.Second {
			t.Errorf("supplied watchdog interval = %s, want 7s", got)
		}
		if got := d.opt.RuleSetDir; got != filepath.Join(dir, "rules") {
			t.Errorf("supplied rule-set directory = %q", got)
		}
		if got := d.nativeSRSDir; got != filepath.Join(dir, "config.yaml.native-srs") {
			t.Errorf("native assets did not follow configuration: %q", got)
		}
		if got := d.eng.FakeIPRuntime.Path; got != filepath.Join(dir, "config.yaml.fake-ip.db") {
			t.Errorf("FakeIP database did not follow configuration: %q", got)
		}
		if got := d.eng.LogOutput; got != filepath.Join(dir, "sing-box.log") {
			t.Errorf("engine log path = %q", got)
		}
		if d.opt.DeviceNames == nil {
			t.Fatal("constructor discarded the supplied name lookup")
		}
		// If defaulting mistakenly replaces the fake, cancellation stops the
		// production lookup before any platform check or discovery.
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if got := d.opt.DeviceNames(ctx, nil)[mac].Hostname; got != "synthetic-client" {
			t.Errorf("supplied name lookup returned %q", got)
		}
		audit := journal.NewSet("")[journal.Audit]
		journals[journal.Audit] = audit
		if d.Journal(journal.Audit) != audit {
			t.Error("daemon no longer shares the supplied journal set")
		}
		checkConstructorConnectionError(t, d, system)
	})

	t.Run("explicit_off_without_system_journal", func(t *testing.T) {
		setConstructorMemoryLimit(t, "off", math.MaxInt64)
		dir := t.TempDir()
		d := New(Options{Journals: journal.Set{}, RuleSetDir: filepath.Join(dir, "rules")})
		checkConstructorMemory(t, d, math.MaxInt64, math.MaxInt64)
		if d.Journal(journal.System) != nil || d.eng.OnConnectionError != nil {
			t.Error("an explicitly empty journal set gained a system journal or callback")
		}
		if got := d.nativeSRSDir; got != filepath.Join(dir, "rules", "native") {
			t.Errorf("native assets did not follow the supplied rule-set directory: %q", got)
		}
	})
}

func setConstructorMemoryLimit(t *testing.T, env string, limit int64) {
	t.Helper()
	t.Setenv("GOMEMLIMIT", env)
	if env == "" {
		if err := os.Unsetenv("GOMEMLIMIT"); err != nil {
			t.Fatal(err)
		}
	}
	previous := debug.SetMemoryLimit(limit)
	t.Cleanup(func() { debug.SetMemoryLimit(previous) })
}

func checkConstructorMemory(t *testing.T, d *Daemon, baseline, fallback int64) {
	t.Helper()
	// Read the staged budget without starting the daemon or applying a policy.
	if d.apply.memoryBaseline != baseline || d.apply.memoryActive != baseline || d.apply.memoryDefault != fallback {
		t.Errorf("memory baseline/active/default = %d/%d/%d, want %d/%d/%d",
			d.apply.memoryBaseline, d.apply.memoryActive, d.apply.memoryDefault, baseline, baseline, fallback)
	}
	requireLimit(t, baseline)
}

func checkConstructorConnectionError(t *testing.T, d *Daemon, system *journal.Journal) {
	t.Helper()
	if system == nil || d.eng.OnConnectionError == nil {
		t.Fatal("system journal connection error callback was not wired")
	}
	d.eng.OnConnectionError(netip.MustParseAddr("192.0.2.10"), "synthetic connection failure")
	entries := system.Find(journal.Query{}, nil).Entries
	if len(entries) != 1 || entries[0].Source != "sing-box" || !strings.Contains(entries[0].Message, "synthetic connection failure") {
		t.Errorf("system journal did not record the engine error: %+v", entries)
	}
}
