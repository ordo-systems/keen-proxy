package daemon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/fakeip"
	"github.com/ordo-systems/keen-proxy/internal/domain/geoip"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

type cancelAfterLog struct {
	bytes.Buffer
	cancel context.CancelFunc
}

func (l *cancelAfterLog) Write(p []byte) (int, error) {
	defer l.cancel()
	return l.Buffer.Write(p)
}

func TestPersistConfigRespectsInstallerLockDuringMigration(t *testing.T) {
	prefix := t.TempDir()
	path := filepath.Join(prefix, "etc", "keenproxy", "config.yaml")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	original := []byte("schema_version: 1\n# installer must be able to roll back\n")
	require.NoError(t, os.WriteFile(path, original, 0o600))
	lock := filepath.Join(prefix, "var", "lock", "keenproxy-install.lock")
	require.NoError(t, os.MkdirAll(lock, 0o700))

	d := New(Options{ConfigPath: path})
	cfg, err := configstore.Load(path)
	require.NoError(t, err)
	cfg.LAN.Interface = "lan-test"
	require.ErrorIs(t, d.persistConfig(cfg, false), os.ErrExist, "persistence did not respect the installer lock")
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, original, got, "persistence changed the legacy file while the lock was held")

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	log := &cancelAfterLog{cancel: cancel}
	d.log = slog.New(slog.NewTextHandler(log, nil))
	d.mu.Lock()
	err = d.confirmConfigStorageLocked()
	d.mu.Unlock()
	require.NoError(t, err)
	d.runConfigMigration(ctx, nil)
	require.Contains(t, log.String(), "keenproxy-install.lock is already held", "migration warning does not identify the held lock")

	require.NoError(t, os.Remove(lock))
	require.NoError(t, d.persistConfig(cfg, false), "persist after installer releases lock")
	legacy, err := configstore.Legacy(path)
	require.NoError(t, err)
	require.False(t, legacy, "legacy config was not migrated")
	saved, err := configstore.Load(path)
	require.NoError(t, err)
	require.Equal(t, cfg.LAN.Interface, saved.LAN.Interface, "configuration was not saved after lock release")
}

func TestConfigMigrationRecoversOnlyItsOwnLock(t *testing.T) {
	for _, tt := range []struct {
		name, marker  string
		blocked, held bool
	}{
		{name: "interrupted release", marker: ".keenproxy-install-v1/keenproxy-install.lock", blocked: true},
		{name: "interrupted migration", marker: ".keenproxy-install-v1"},
		{name: "live installer before marker replacement", marker: ".keenproxy-install-v1", blocked: true, held: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			prefix := t.TempDir()
			path := filepath.Join(prefix, "etc", "keenproxy", "config.yaml")
			require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
			original := []byte("schema_version: 1\n# retain legacy configuration until installer retry\n")
			require.NoError(t, os.WriteFile(path, original, 0o600))
			lockDir := filepath.Join(prefix, "var", "lock")
			require.NoError(t, os.MkdirAll(filepath.Join(lockDir, tt.marker), 0o700))
			lock := filepath.Join(lockDir, "keenproxy-install.lock")
			require.NoError(t, os.Symlink(tt.marker, lock))
			if tt.held {
				gate, err := os.Open(filepath.Join(lockDir, ".keenproxy-install-v1"))
				require.NoError(t, err)
				defer gate.Close()
				require.NoError(t, unix.Flock(int(gate.Fd()), unix.LOCK_EX|unix.LOCK_NB))
			}

			d := New(Options{ConfigPath: path})
			cfg, err := configstore.Load(path)
			require.NoError(t, err)
			err = d.persistConfig(cfg, false)
			if tt.blocked {
				require.ErrorIs(t, err, os.ErrExist, "migration did not respect the installer lock")
				got, err := os.ReadFile(path)
				require.NoError(t, err)
				require.Equal(t, original, got, "migration changed legacy configuration")
			} else {
				require.NoError(t, err, "migration did not recover its lock")
				legacy, err := configstore.Legacy(path)
				require.NoError(t, err)
				require.False(t, legacy, "configuration was not migrated")
			}
		})
	}
}

func TestManagedStartupRetriesDurabilityWithoutChangingPrevious(t *testing.T) {
	prefix := t.TempDir()
	path := filepath.Join(prefix, "etc", "keenproxy", "config.yaml")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	cfg := quietConfig(t)
	cfg.Intercept.Mode = model.InterceptTProxy
	cfg.LAN.Interface = "lan-before"
	require.NoError(t, configstore.Save(path, cfg))
	cfg.LAN.Interface = "lan-current"
	require.NoError(t, configstore.Save(path, cfg))
	original, err := os.ReadFile(path)
	require.NoError(t, err)
	// Confirming a managed root must not wait for an installer or interception.
	lock := filepath.Join(prefix, "var", "lock", "keenproxy-install.lock")
	require.NoError(t, os.MkdirAll(lock, 0o700))
	d := newMemoryDaemon(t, path, &gateRunner{})
	t.Cleanup(d.shutdown)
	d.opt.InitialConfig = cfg
	d.tproxyProbe = func(context.Context) kmods.TProxyReadiness {
		return kmods.TProxyReadiness{State: kmods.TProxyUnavailable}
	}
	confirm := d.confirmManagedConfig
	d.confirmManagedConfig = func(string) (bool, error) {
		return true, configstore.ErrDurabilityUncertain
	}
	d.mu.Lock()
	activated, err := d.startLocked(t.Context(), d.applyLocked)
	d.mu.Unlock()
	require.NoError(t, err, "expected management-only startup")
	require.NotNil(t, activated, "expected management-only startup")
	status := d.Status(t.Context())
	require.True(t, status.SaveDurabilityUncertain, "startup did not distinguish unconfirmed durability: %+v", status)
	require.False(t, status.SavePending, "startup did not distinguish unconfirmed durability: %+v", status)
	require.False(t, status.ConfigMigrationPending, "startup did not distinguish unconfirmed durability: %+v", status)
	require.ErrorContains(t, d.RetrySavedTProxy(t.Context()), "saved configuration is not confirmed", "saved retry did not reject the unconfirmed root")
	d.confirmManagedConfig = confirm
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	d.runConfigMigration(ctx, activated)
	require.False(t, d.Status(t.Context()).SaveDurabilityUncertain, "successful managed confirmation did not clear the warning")
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, original, got, "confirmation replaced the managed root")
	previous, err := configstore.Previous(path)
	require.NoError(t, err)
	require.Equal(t, "lan-before", previous.LAN.Interface, "confirmation changed previous")
}

func TestApplyCannotSupersedeUninitializedStartupSnapshot(t *testing.T) {
	cfg := quietConfig(t)
	path := writeSavedConfig(t, cfg)
	before, err := os.ReadFile(path)
	require.NoError(t, err)
	d := newMemoryDaemon(t, path, &gateRunner{})
	t.Cleanup(d.shutdown)
	d.opt.InitialConfig = cfg
	draft := cfg.Clone()
	draft.LAN.Interface = "lan-test"
	require.ErrorIs(t, d.Apply(t.Context(), draft), ErrConfigStarting, "pre-start Apply")
	require.Nil(t, d.Config(), "pre-start Apply published a live configuration")
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, before, raw, "pre-start Apply modified saved config")
}

func TestConfigChangesRegressionOrderedSummary(t *testing.T) {
	fixture := func() (*model.Config, *model.Config) {
		budget := model.MemoryLimitMiB(256)
		before := &model.Config{
			Connections:   []model.Connection{{Link: "trojan://synthetic-old-secret@old.example.invalid"}},
			Subscriptions: []model.Subscription{{URL: "https://feed.example.invalid/old-credential"}},
			Groups:        []model.Group{{Entries: []string{"old-group.example.invalid"}}},
			Networks:      []model.Network{{CIDR: "198.51.100.0/25"}, {CIDR: "198.51.100.128/25"}},
			Clients:       []model.Client{{MAC: "02:00:00:00:00:01"}},
			NDMSPolicy:    "old-synthetic-policy",
			LAN: model.LAN{
				Interface: "old-ingress", WAN: "old-uplink",
				ConfirmedLANs: map[string]string{
					"keep": "keep-fingerprint", "rotate-1": "old-fingerprint-1", "rotate-2": "old-fingerprint-2",
					"gone-1": "gone-fingerprint-1", "gone-2": "gone-fingerprint-2", "gone-3": "gone-fingerprint-3",
				},
			},
		}
		after := &model.Config{
			Connections: []model.Connection{
				{Link: "trojan://synthetic-new-secret@new.example.invalid"},
				{Outbound: map[string]any{"password": "synthetic-outbound-secret"}},
			},
			Subscriptions:         []model.Subscription{{URL: "https://feed.example.invalid/new-credential"}},
			Groups:                []model.Group{{Entries: []string{"new-group.example.invalid"}}},
			Networks:              []model.Network{{CIDR: "198.51.100.0/24"}},
			Clients:               []model.Client{{MAC: "02:00:00:00:00:02"}},
			NDMSPolicy:            "new-synthetic-policy",
			NDMSInheritUnassigned: true,
			LAN: model.LAN{
				Interface: "new-ingress", WAN: "new-uplink", AdditionalWANs: []string{"backup-uplink"}, StrictIngress: true,
				ConfirmedLANs: map[string]string{
					"keep": "keep-fingerprint", "rotate-1": "new-fingerprint-1", "rotate-2": "new-fingerprint-2",
					"added": "added-fingerprint",
				},
			},
			DNS:                model.DNS{Upstreams: []string{"https://resolver.example.invalid/private-path"}},
			Intercept:          model.Intercept{TCPPort: 10500},
			InterceptionBypass: []model.InterceptionBypass{{Name: "synthetic-bypass"}},
			Firewall:           model.Firewall{Backend: "nftables"},
			API: model.API{
				TokenFile: "/synthetic/token-path", NoTokenFrom: []string{"203.0.113.0/25", "192.0.2.0/24"},
			},
			GeoIP: model.GeoIP{
				DownloadVia: "synthetic-download-route",
				Databases:   []model.GeoIPDatabase{{URL: "https://database.example.invalid/private-path"}},
			},
			System: model.System{LogLevel: "error", MemoryLimitMiB: &budget},
		}
		return before, after
	}
	before, after := fixture()
	wantBefore, wantAfter := fixture()
	for _, tc := range []struct {
		name        string
		before, cfg *model.Config
		want        string
	}{
		{"apply", before, after,
			"connections: 1 → 2; subscriptions changed; groups changed; networks: 2 → 1; devices changed; " +
				"NDMS policy selection changed; NDMS subnet inheritance enabled; LAN interfaces changed; " +
				"primary WAN exclusion changed; additional WAN exclusions changed; strict ingress enabled; " +
				"LAN confirmations: 1 granted, 2 changed, 3 revoked; DNS changed; interception changed; interception bypass changed; " +
				"firewall backend: iptables → nftables; tokenless login from 203.0.113.0/25, 192.0.2.0/24; " +
				"country database changed; IP database download route changed; journal file log level changed; memory limit: 256 MiB"},
		{"revert", after, before,
			"connections: 2 → 1; subscriptions changed; groups changed; networks: 1 → 2; devices changed; " +
				"NDMS policy selection changed; NDMS subnet inheritance disabled; LAN interfaces changed; " +
				"primary WAN exclusion changed; additional WAN exclusions changed; strict ingress disabled; " +
				"LAN confirmations: 3 granted, 2 changed, 1 revoked; DNS changed; interception changed; interception bypass changed; " +
				"firewall backend: nftables → iptables; tokenless login disabled; " +
				"country database changed; IP database download route changed; journal file log level changed; memory limit cleared"},
		{"first start", nil, after,
			"first start; primary WAN exclusion changed; additional WAN exclusions changed; strict ingress enabled; " +
				"LAN confirmations: 4 granted, 0 changed, 0 revoked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Exact equality also rules out publishing any synthetic private values.
			assert.Equal(t, tc.want, configChanges(tc.before, tc.cfg), "audit summary")
			require.Equal(t, wantBefore, before, "summarizing configuration changed an input")
			require.Equal(t, wantAfter, after, "summarizing configuration changed an input")
		})
	}
}

func TestConfigChangesRegressionComparisonBoundaries(t *testing.T) {
	budget, equalBudget, smallerBudget := model.MemoryLimitMiB(256), model.MemoryLimitMiB(256), model.MemoryLimitMiB(192)
	for _, tc := range []struct {
		name        string
		before, cfg model.Config
		want        string
	}{
		{"equivalent effective values",
			model.Config{Subscriptions: []model.Subscription{{ID: "feed"}}, System: model.System{MemoryLimitMiB: &budget}},
			model.Config{
				Subscriptions: []model.Subscription{{ID: "feed", ManualBackups: []string{}}},
				NDMSProfiles:  []model.NDMSProfile{},
				LAN:           model.LAN{AdditionalInterfaces: []string{}, AdditionalWANs: []string{}, ConfirmedLANs: map[string]string{}},
				Firewall:      model.Firewall{Backend: "iptables"},
				GeoIP:         model.GeoIP{DownloadVia: "direct", Databases: []model.GeoIPDatabase{}},
				System:        model.System{LogLevel: "info", MemoryLimitMiB: &equalBudget},
				Revision:      "ignored-revision",
			}, "no changes"},
		{"empty ordinary collection and explicit empty allowlist", model.Config{},
			model.Config{Connections: []model.Connection{}, API: model.API{NoTokenFrom: []string{}}},
			"connections changed; tokenless login disabled"},
		{"profile-only change", model.Config{}, model.Config{NDMSProfiles: []model.NDMSProfile{{ID: "synthetic-profile"}}},
			"NDMS policy selection changed"},
		{"additional ingress-only change", model.Config{}, model.Config{LAN: model.LAN{AdditionalInterfaces: []string{"synthetic-ingress"}}},
			"LAN interfaces changed"},
		{"one grant and one rotation",
			model.Config{LAN: model.LAN{ConfirmedLANs: map[string]string{"rotate": "old-fingerprint"}}},
			model.Config{LAN: model.LAN{ConfirmedLANs: map[string]string{"rotate": "new-fingerprint", "grant": "granted-fingerprint"}}},
			"LAN confirmations: 1 granted, 1 changed, 0 revoked"},
		{"memory budget replacement", model.Config{System: model.System{MemoryLimitMiB: &budget}},
			model.Config{System: model.System{MemoryLimitMiB: &smallerBudget}}, "memory limit: 256 → 192 MiB"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, configChanges(&tc.before, &tc.cfg), "audit summary")
		})
	}
}

func TestConfigFailureReasonRegression(t *testing.T) {
	const private = "fixture-private-detail"
	raw := errors.New(private)
	link := &compile.LinkQueryError{Connection: "fixture-link"}
	wireGuard := &compile.WireGuardError{Connection: "fixture-peer", Problems: []string{"peer endpoint is required"}}
	stage := atConfigStage(raw, "fixture stage")
	restore := &netfilter.RestoreFailure{
		Err: raw, Line: 1, ExitCode: 2, Table: private, Operation: private, Chain: private, Target: private,
	}
	jump := &netfilter.JumpInsertFailure{
		Jump:     netfilter.Jump{Table: private, From: private, To: private},
		ExitCode: 0, Reason: netfilter.MissingJumpTarget, Err: raw,
	}

	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		// Put the losing error first to distinguish classifier priority from
		// error-tree order. Known public errors replace the stage and suffix.
		{"saved activation over capacity", errors.Join(fakeip.ErrExhausted, &savedRecoveryActivationError{
			cause: fmt.Errorf("%s: %w", private, atConfigStage(context.Canceled, "retry fixture")),
		}), "saved configuration, but activation failed; interception remains inactive: retry fixture: canceled"},
		{"capacity over unavailable", errors.Join(engine.ErrFakeIPStore, fakeip.ErrExhausted),
			"FakeIP address book capacity exceeded (4096 lifetime names); remove unassigned names from FakeIP groups or turn off FakeIP for those groups, then reapply"},
		{"unavailable over budget", errors.Join(compile.ErrIngressRuleBudget, engine.ErrFakeIPStore),
			"FakeIP address book unavailable"},
		{"budget over unsafe topology", errors.Join(compile.ErrOpenWrtScopeTopology, compile.ErrIngressRuleBudget),
			"exceeds the multi-interface firewall rule budget"},
		{"unsafe topology over subscription", errors.Join(compile.ErrSubscriptionProfile, compile.ErrOpenWrtScopeTopology),
			"unsafe openwrt_scope topology"},
		{"subscription over network limit", errors.Join(geoip.ErrTooManyNetworks, compile.ErrSubscriptionProfile),
			"unsupported or unsafe subscription proxy profile"},
		{"network limit over database size", errors.Join(geoip.ErrDatabaseTooLarge, geoip.ErrTooManyNetworks),
			"IP database search tree holds more networks than its node count allows"},
		{"database size over invalid tree", errors.Join(geoip.ErrInvalidTree, geoip.ErrDatabaseTooLarge),
			"IP database exceeds the supported network or prefix count"},
		{"invalid tree over saved connection", errors.Join(link, geoip.ErrInvalidTree), "IP database search tree is invalid"},
		{"saved link over stage and suffix", errors.Join(stage, restore, wireGuard, link),
			`connection "fixture-link": link has a malformed query; correct the link and apply`},
		{"saved WireGuard", wireGuard, `connection "fixture-peer": wireguard peer endpoint is required; correct the connection and apply`},

		{"explicit stage over topology", errors.Join(errProtectionPreflight, stage), "fixture stage"},
		{"first explicit stage", errors.Join(stage, atConfigStage(raw, "later fixture stage")), "fixture stage"},
		{"topology over policy route", errors.Join(errPolicyRouteAcquisition, errProtectionPreflight), "prepare runtime topology snapshot"},
		{"policy route over interception", errors.Join(errInstallInterception, errPolicyRouteAcquisition), "acquire TPROXY policy route"},
		{"interception with timed out suffix", errors.Join(context.DeadlineExceeded, errInstallInterception), "interception rules: timed out"},

		{"restore over jump", errors.Join(stage, jump, restore), "fixture stage: iptables-restore failed at line 1 (exit 2)"},
		{"restore line without exit", &netfilter.RestoreFailure{Err: raw, Line: 7, ExitCode: -1},
			"apply interception configuration: iptables-restore failed at line 7 (exit -1)"},
		{"restore exit without line", &netfilter.RestoreFailure{Err: raw, ExitCode: 0},
			"apply interception configuration: iptables-restore failed (exit 0)"},
		{"restore without exit or line", &netfilter.RestoreFailure{Err: context.DeadlineExceeded, ExitCode: -1},
			"apply interception configuration: iptables-restore failed"},
		{"jump over generic suffix", errors.Join(context.DeadlineExceeded, jump),
			"apply interception configuration: could not insert firewall jump (missing_target, exit 0)"},
		{"jump without exit", &netfilter.JumpInsertFailure{Err: raw, ExitCode: -1, Reason: "command_failed"},
			"apply interception configuration: could not insert firewall jump (command_failed)"},

		{"deadline over cancellation", errors.Join(context.Canceled, context.DeadlineExceeded), "apply interception configuration: timed out"},
		{"cancellation over busy address", errors.Join(syscall.EADDRINUSE, context.Canceled), "apply interception configuration: canceled"},
		{"busy over unavailable address", fmt.Errorf("%w and %w", syscall.EADDRNOTAVAIL, syscall.EADDRINUSE),
			"apply interception configuration: address already in use"},
		{"unavailable address", syscall.EADDRNOTAVAIL, "apply interception configuration: address not available"},
		{"unknown lookalike", errors.New("context deadline exceeded: " + private), "apply interception configuration"},
		{"nil", nil, "apply interception configuration"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.err
			if err != nil {
				err = fmt.Errorf("%s: %w", private, err)
			}
			assert.Equal(t, tc.want, configFailureReason(err), "safe failure reason")
		})
	}
}

func TestConfigUpgradeLockLifecycleRegression(t *testing.T) {
	const marker = ".keenproxy-install-v1"
	fixture := func(t *testing.T) (*Daemon, *bytes.Buffer, string) {
		t.Helper()
		prefix := t.TempDir()
		log := new(bytes.Buffer)
		return &Daemon{
			opt: Options{ConfigPath: filepath.Join(prefix, "etc", "keenproxy", "config.yaml")},
			log: slog.New(slog.NewTextHandler(log, nil)),
		}, log, filepath.Join(prefix, "var", "lock")
	}
	acquire := func(t *testing.T, d *Daemon) func() {
		t.Helper()
		unlock, err := d.lockConfigUpgrade()
		var release func()
		if unlock != nil {
			release = sync.OnceFunc(unlock)
			t.Cleanup(release)
		}
		require.NoError(t, err, "acquire upgrade lock")
		require.NotNil(t, unlock, "acquire upgrade lock")
		return release
	}
	checkRejected := func(t *testing.T, d *Daemon, diagnostic string, cause error) {
		t.Helper()
		unlock, err := d.lockConfigUpgrade()
		if unlock != nil {
			t.Cleanup(unlock)
		}
		require.Nil(t, unlock, "want no release callback")
		require.Error(t, err)
		require.True(t, strings.HasPrefix(err.Error(), diagnostic+": "), "want prefix %q, got %v", diagnostic+": ", err)
		if cause != nil {
			require.ErrorIs(t, err, cause)
		}
	}

	t.Run("custom-config-never-publishes-a-lock", func(t *testing.T) {
		d, log, lockDir := fixture(t)
		d.opt.ConfigPath = filepath.Join(filepath.Dir(d.opt.ConfigPath), "custom.yaml")
		acquire(t, d)()
		_, err := os.Lstat(filepath.Dir(lockDir))
		require.ErrorIs(t, err, os.ErrNotExist, "custom configuration touched upgrade state")
		require.Empty(t, log.String(), "custom configuration touched upgrade state")
	})
	t.Run("owner-release-and-reacquisition", func(t *testing.T) {
		d, log, lockDir := fixture(t)
		gate, lock := filepath.Join(lockDir, marker), filepath.Join(lockDir, "keenproxy-install.lock")
		release := acquire(t, d)
		gateInfo, err := os.Stat(gate)
		require.NoError(t, err, "owner did not create its gate directory")
		require.True(t, gateInfo.IsDir(), "owner did not create its gate directory")
		// A second claimant contends while the original owner still holds the gate.
		other := &Daemon{opt: d.opt, log: d.log}
		checkRejected(t, other, "configuration migration pending: could not acquire installer lock", os.ErrExist)
		target, err := os.Readlink(lock)
		require.NoError(t, err, "owner's published lock changed after contention")
		require.Equal(t, marker, target, "owner's published lock changed after contention")
		release()
		_, err = os.Lstat(lock)
		require.ErrorIs(t, err, os.ErrNotExist, "owner did not unpublish the lock")

		// Recover an interrupted migration's own marker on the same gate.
		require.NoError(t, os.Symlink(marker, lock))
		acquire(t, other)()
		_, err = os.Lstat(lock)
		require.ErrorIs(t, err, os.ErrNotExist, "recovered lock was not unpublished")
		got, err := os.Stat(gate)
		require.NoError(t, err, "reacquisition changed the gate")
		require.True(t, os.SameFile(gateInfo, got), "reacquisition changed the gate")
		require.Empty(t, log.String(), "reacquisition warned")
	})
	t.Run("prepare-failure-precedes-open", func(t *testing.T) {
		d, _, lockDir := fixture(t)
		require.NoError(t, os.WriteFile(filepath.Dir(lockDir), []byte("parent fixture"), 0o600))
		checkRejected(t, d, "prepare configuration upgrade lock", nil)
	})
	t.Run("open-failure-precedes-publication", func(t *testing.T) {
		d, _, lockDir := fixture(t)
		require.NoError(t, os.MkdirAll(lockDir, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(lockDir, marker), []byte("not a gate directory"), 0o600))
		checkRejected(t, d, "open configuration upgrade lock", nil)
		_, err := os.Lstat(filepath.Join(lockDir, "keenproxy-install.lock"))
		require.ErrorIs(t, err, os.ErrNotExist, "open failure still published the lock")
	})
	t.Run("foreign-lock-is-not-replaced", func(t *testing.T) {
		d, _, lockDir := fixture(t)
		require.NoError(t, os.MkdirAll(lockDir, 0o700))
		lock := filepath.Join(lockDir, "keenproxy-install.lock")
		require.NoError(t, os.Symlink("foreign-owner", lock))
		checkRejected(t, d, "configuration migration pending: could not acquire installer lock", os.ErrExist)
		got, err := os.Readlink(lock)
		require.NoError(t, err, "foreign lock was changed")
		require.Equal(t, "foreign-owner", got, "foreign lock was changed")
		// Once its owner unpublishes, the failed claimant must not hold the gate.
		require.NoError(t, os.Remove(lock))
		acquire(t, d)()
	})
	t.Run("failed-unpublish-warns-and-still-releases", func(t *testing.T) {
		d, log, lockDir := fixture(t)
		release := acquire(t, d)
		require.NoError(t, os.Remove(filepath.Join(lockDir, "keenproxy-install.lock")))
		require.Empty(t, log.String(), "acquisition warned before release")
		release()
		require.Contains(t, log.String(), "level=WARN", "missing release failure warning")
		require.Contains(t, log.String(), "could not release configuration upgrade lock", "missing release failure warning")
		acquire(t, d)()
	})
}

func TestConfigurationRestoreFailurePreservesAcceptedState(t *testing.T) {
	readFailure := errors.New("fixture ingress snapshot interrupted")
	for _, tt := range []struct {
		name        string
		cancel      bool
		readErr     error
		scope       string
		sameIngress bool
		wantCause   error
		wantStage   string
		wantDetail  string
		wantFresh   bool
	}{
		{name: "cancellation precedes discovery", cancel: true, readErr: readFailure,
			wantCause: context.Canceled, wantStage: "prepare runtime topology snapshot"},
		{name: "read failure precedes scope validation", readErr: readFailure, scope: "fixture scope unavailable",
			wantCause: readFailure, wantStage: "prepare runtime topology snapshot"},
		{name: "scope failure precedes compilation", scope: "fixture scope unavailable",
			wantCause: compile.ErrOpenWrtScopeTopology, wantDetail: "fixture scope unavailable"},
		{name: "compile failure restores routing neighbors but keeps observations", wantStage: "compile configuration",
			wantDetail: "missing scoped group", wantFresh: true},
		{name: "unchanged ingress preserves prior observations", sameIngress: true, wantStage: "compile configuration",
			wantDetail: "missing scoped group"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tt.cancel {
				cancel()
			}
			d, cfg := configurationRestoreFixture(t)
			// A missing group stops compilation before any runtime dependency can start.
			cfg.OpenWrtScope = &model.OpenWrtScope{Group: "missing"}
			rollbackInterface := "br-accepted"
			if tt.sameIngress {
				rollbackInterface = "br-observed"
			}
			d.apply.rollbackIngress = []string{rollbackInterface}
			reads := 0
			d.readTopology = func(candidate *model.Config) (topology.Topology, error) {
				reads++
				assert.Same(t, cfg, candidate, "discovery used the draft instead of the rollback configuration")
				return topology.Topology{PrimaryIfIndex: 43, ScopeUnavailable: tt.scope,
					Ingress: topology.IngressSelection{Interfaces: []string{"br-observed"}}}, tt.readErr
			}
			d.mu.Lock()
			err := d.restoreConfigurationLocked(ctx, cfg, d.apply.rollbackIngress, d.plan.Interfaces)
			d.mu.Unlock()
			assert.Error(t, err)
			if tt.wantCause != nil {
				assert.ErrorIs(t, err, tt.wantCause)
			}
			if tt.wantStage != "" {
				assert.Equal(t, tt.wantStage, configFailureStage(err))
			}
			if tt.wantDetail != "" {
				assert.ErrorContains(t, err, tt.wantDetail)
			}
			wantReads := 1
			if tt.cancel {
				wantReads = 0
			}
			assert.Equal(t, wantReads, reads, "topology read count (canceled=%t)", tt.cancel)
			wantPlan := netfilter.Plan{Mode: model.InterceptRedirect, Interfaces: []string{"br-draft"}}
			wantTopology := topology.Topology{PrimaryIfIndex: 42, Ingress: topology.IngressSelection{
				Interfaces: []string{"br-draft"},
			}}
			assert.Equal(t, "draft", d.cfg.Revision, "failure disturbed accepted recovery state")
			assert.Same(t, cfg, d.live.Load(), "failure disturbed accepted recovery state")
			assert.Same(t, cfg, d.apply.rollbackPending, "failure disturbed accepted recovery state")
			assert.Equal(t, []string{rollbackInterface}, d.apply.rollbackIngress, "failure disturbed accepted recovery state")
			assert.Equal(t, wantTopology, d.topology, "failure disturbed accepted recovery state")
			assert.Equal(t, wantPlan, d.plan, "failure disturbed accepted recovery state")
			assert.True(t, d.planOn, "failure disturbed accepted recovery state")
			assert.True(t, d.planPending, "failure disturbed accepted recovery state")
			assert.False(t, d.planDetachPending, "failure disturbed accepted recovery state")
			assert.False(t, d.dnsResumeAfterFirewall, "failure disturbed accepted recovery state")
			assert.False(t, d.dependenciesPending, "failure disturbed accepted recovery state")
			assert.Equal(t, configurationRestoreAcceptedNeighbors(), d.neighbors, "routing neighbors")
			wantOwners := map[netip.Addr]string{netip.MustParseAddr("192.0.2.11"): "02:00:00:00:00:11"}
			if tt.wantFresh {
				// Both conflicting addresses on the one eligible LAN remain evidence
				// because the configuration still has an additional LAN.
				wantOwners = map[netip.Addr]string{
					netip.MustParseAddr("192.0.2.21"): "02:00:00:00:00:22",
					netip.MustParseAddr("192.0.2.22"): "02:00:00:00:00:22",
				}
			}
			assert.Equal(t, wantOwners, d.observedOwners, "journal ownership")
			_, err = os.Stat(d.opt.RuleSetDir)
			assert.ErrorIs(t, err, os.ErrNotExist, "preparation failure reached rule-set storage")
		})
	}
}

func configurationRestoreFixture(t *testing.T) (*Daemon, *model.Config) {
	t.Helper()
	cfg := &model.Config{}
	cfg.Defaults()
	cfg.Revision = "accepted"
	cfg.LAN.Interface = "br-observed"
	cfg.LAN.AdditionalInterfaces = []string{"br-secondary"}
	cfg.Intercept.Mode = model.InterceptRedirect
	cfg.DNS.Listen = "127.0.0.1:1053"
	const arp = `IP address HW type Flags HW address Mask Device
192.0.2.21 0x1 0x2 02:00:00:00:00:22 * br-observed
192.0.2.22 0x1 0x2 02:00:00:00:00:22 * br-observed
192.0.2.23 0x1 0x2 02:00:00:00:00:23 * br-ineligible
`
	dir := t.TempDir()
	path := filepath.Join(dir, "arp")
	require.NoError(t, os.WriteFile(path, []byte(arp), 0o600))
	oldIP := netip.MustParseAddr("192.0.2.11")
	const oldMAC = "02:00:00:00:00:11"
	d := &Daemon{
		cfg:   &model.Config{Revision: "draft"},
		apply: applyRuntime{rollbackPending: cfg},
		opt: Options{ARPPath: path, RuleSetDir: filepath.Join(dir, "rules"), WatchInterval: time.Hour,
			Firewall: &netfilter.Firewall{Run: firewallPlanRunner{}}},
		log: slog.New(slog.DiscardHandler),
		interceptionRuntime: interceptionRuntime{
			plan: netfilter.Plan{Mode: model.InterceptRedirect, Interfaces: []string{"br-draft"}},
			topology: topology.Topology{PrimaryIfIndex: 42, Ingress: topology.IngressSelection{
				Interfaces: []string{"br-draft"},
			}},
			planOn:           true,
			planPending:      true,
			ingressInstalled: true,
		},
		deviceRuntime: deviceRuntime{
			neighbors:      configurationRestoreAcceptedNeighbors(),
			observedOwners: map[netip.Addr]string{oldIP: oldMAC},
		},
	}
	d.live.Store(cfg)
	return d, cfg
}

// Each call owns a fresh map so in-place changes cannot alter the expectation.
func configurationRestoreAcceptedNeighbors() devices.Neighbors {
	return devices.Neighbors{Unique: map[string]devices.ARPBinding{
		"02:00:00:00:00:11": {IP: netip.MustParseAddr("192.0.2.11"), Interface: "br-accepted"},
	}}
}

func TestInstallationSecretStorageRegression(t *testing.T) {
	const fixture = "0123456789abcdef0123456789abcdef"
	newDaemon := func(config string) *Daemon { return &Daemon{opt: Options{ConfigPath: config}} }
	wantFailure := func(t *testing.T, d *Daemon, message string) {
		t.Helper()
		got, err := d.loadInstallationSecret()
		assert.Empty(t, got, "expected no value")
		assert.EqualError(t, err, message)
	}
	wantFixture := func(t *testing.T, d *Daemon) {
		t.Helper()
		got, err := d.loadInstallationSecret()
		require.NoError(t, err, "load did not return the synthetic fixture")
		require.Equal(t, fixture, got, "load did not return the synthetic fixture")
	}
	writeFixture := func(t *testing.T, path, contents string) {
		t.Helper()
		require.NoError(t, os.WriteFile(path, []byte(contents), 0o600))
	}
	chmod := func(t *testing.T, path string, mode os.FileMode) {
		t.Helper()
		require.NoError(t, os.Chmod(path, mode))
	}

	t.Run("directory checks precede mode and size checks", func(t *testing.T) {
		dir := t.TempDir()
		config := filepath.Join(dir, "synthetic.yml")
		path := config + ".installation-secret"
		writeFixture(t, path, "short")
		chmod(t, path, 0o644)
		chmod(t, dir, 0o770)

		d := newDaemon(config)
		wantFailure(t, d, "installation secret directory is not private for writes")
		chmod(t, dir, 0o700)
		wantFailure(t, d, "installation secret file permissions must be 0600")
		chmod(t, path, 0o600)
		wantFailure(t, d, "installation secret file must contain exactly 32 bytes")
		contents, err := os.ReadFile(path)
		require.NoError(t, err, "rejected file changed")
		require.Equal(t, "short", string(contents), "rejected file changed")
		writeFixture(t, path, fixture)
		wantFixture(t, d)
	})

	t.Run("file owner must match the expected daemon user", func(t *testing.T) {
		dir := t.TempDir()
		const name = "synthetic-secret"
		path := filepath.Join(dir, name)
		writeFixture(t, path, fixture)
		chmod(t, path, 0o600)
		var st unix.Stat_t
		require.NoError(t, unix.Lstat(path, &st), "could not inspect the synthetic file")
		fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		require.NoError(t, err, "could not open the private directory")
		defer unix.Close(fd)

		got, err := readInstallationSecret(fd, name, st.Uid)
		require.NoError(t, err, "the actual owner should read the synthetic fixture")
		require.Equal(t, fixture, string(got[:]), "the actual owner should read the synthetic fixture")
		got, err = readInstallationSecret(fd, name, st.Uid^1)
		require.EqualError(t, err, "installation secret file must be owned by the daemon user", "a different expected owner should be rejected without returning data")
		require.Equal(t, [32]byte{}, got, "a different expected owner should be rejected without returning data")
	})

	t.Run("missing and symlinked directories fail before file creation", func(t *testing.T) {
		dir := t.TempDir()
		missing := filepath.Join(dir, "missing")
		d := newDaemon(filepath.Join(missing, "synthetic.yml"))
		wantFailure(t, d, "could not open installation secret directory")
		_, err := os.Lstat(missing)
		require.ErrorIs(t, err, os.ErrNotExist, "an attempt to load created the missing directory")

		link := filepath.Join(dir, "link")
		target := t.TempDir()
		require.NoError(t, os.Symlink(target, link))
		wantFailure(t, newDaemon(filepath.Join(link, "synthetic.yml")), "could not open installation secret directory")
		entries, err := os.ReadDir(target)
		require.NoError(t, err, "an attempt to load touched the symlink target")
		require.Empty(t, entries, "an attempt to load touched the symlink target")
	})

	t.Run("cached value stays stable but a configuration path is still required", func(t *testing.T) {
		config := filepath.Join(savedConfigDir(t), "synthetic.yml")
		path := config + ".installation-secret"
		d := newDaemon(config)
		writeFixture(t, path, fixture)
		wantFixture(t, d)
		wantFixture(t, newDaemon(config))
		writeFixture(t, path, "short")
		wantFixture(t, d)
		wantFailure(t, newDaemon(config), "installation secret file must contain exactly 32 bytes")

		d.opt.ConfigPath = ""
		wantFailure(t, d, "subscription HWID requires a persistent configuration path")
	})

	t.Run("save failure does not cache or leave a temporary file", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root can create a file in a directory without owner write permission")
		}
		dir := t.TempDir()
		config := filepath.Join(dir, "synthetic.yml")
		d := newDaemon(config)
		chmod(t, dir, 0o500)
		t.Cleanup(func() { chmod(t, dir, 0o700) })
		wantFailure(t, d, "could not save installation secret")
		entries, err := os.ReadDir(dir)
		require.NoError(t, err, "failed save left a file behind")
		require.Empty(t, entries, "failed save left a file behind")
		chmod(t, dir, 0o700)
		writeFixture(t, config+".installation-secret", fixture)
		wantFixture(t, d)
	})

	t.Run("concurrent first use publishes one private file for fresh and cached loads", func(t *testing.T) {
		dir := savedConfigDir(t)
		config := filepath.Join(dir, "synthetic.yml")
		first, second := newDaemon(config), newDaemon(config)
		start := make(chan struct{})
		type result struct {
			value string
			err   error
		}
		results := make(chan result, 4)
		for _, d := range []*Daemon{first, first, second, second} {
			go func() {
				<-start
				value, err := d.loadInstallationSecret()
				results <- result{value, err}
			}()
		}
		close(start)
		var values [4]result
		for i := range values {
			values[i] = <-results
		}

		path := config + ".installation-secret"
		var st unix.Stat_t
		require.NoError(t, unix.Lstat(path, &st))
		require.EqualValues(t, unix.S_IFREG|0o600, st.Mode, "expected a regular 0600 secret file owned by the daemon user")
		require.Equal(t, uint32(os.Geteuid()), st.Uid, "expected a regular 0600 secret file owned by the daemon user")
		persisted, err := os.ReadFile(path)
		require.NoError(t, err, "expected exactly 32 persisted bytes")
		require.Len(t, persisted, 32, "expected exactly 32 persisted bytes")
		for _, r := range values {
			assert.NoError(t, r.err, "concurrent load disagreed with the persisted value")
			assert.Equal(t, string(persisted), r.value, "concurrent load disagreed with the persisted value")
		}
		got, err := newDaemon(config).loadInstallationSecret()
		assert.NoError(t, err, "fresh load disagreed with the persisted value")
		assert.Equal(t, string(persisted), got, "fresh load disagreed with the persisted value")
		entries, err := os.ReadDir(dir)
		assert.NoError(t, err, "expected no leftover temporary files")
		assert.Len(t, entries, 1, "expected no leftover temporary files")
	})
}

const (
	migrationSettings = "api:\n  token_file: unused-fixture-token\nfailover:\n  url: http://probe.invalid/unused\n"
	migrationRoot     = "schema_version: 1\nlan:\n  interface: lan-current\n# original\n" + migrationSettings
	migrationPrevious = "schema_version: 1\nlan:\n  interface: lan-previous\n# rollback\n" + migrationSettings
	migrationChecked  = `level=INFO msg="configuration storage check complete"`
	migrationDone     = `level=INFO msg="configuration storage migration complete"`
)

type migrationTestLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *migrationTestLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *migrationTestLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func migrationTestDaemon(t *testing.T) (*Daemon, string, *migrationTestLog) {
	t.Helper()
	prefix := t.TempDir()
	path := filepath.Join(prefix, "etc", "keenproxy", "config.yaml")
	lock := filepath.Join(prefix, "var", "lock", "keenproxy-install.lock")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	writeMigrationTestFile(t, path, migrationRoot)
	writeMigrationTestFile(t, path+".previous", migrationPrevious)
	log := new(migrationTestLog)
	d := &Daemon{
		opt:      Options{ConfigPath: path},
		log:      slog.New(slog.NewTextHandler(log, nil)),
		journals: journal.NewSet(""),
		apply:    applyRuntime{migrationPending: true},
		daemonHooks: daemonHooks{
			confirmManagedConfig: configstore.ConfirmManaged,
			saveConfig:           configstore.Save,
		},
	}
	return d, lock, log
}

func writeMigrationTestFile(t *testing.T, path, text string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, []byte(text), 0o600))
}

func assertMigrationFile(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	require.NoError(t, err, "%s read failed", filepath.Base(path))
	require.Equal(t, want, string(got), "%s changed unexpectedly", filepath.Base(path))
}

func assertMigrationSaved(t *testing.T, d *Daemon, current, previous string) {
	t.Helper()
	path := d.opt.ConfigPath
	legacy, err := configstore.Legacy(path)
	require.NoError(t, err, "configuration not converted")
	require.False(t, legacy, "configuration not converted")
	got, err := configstore.Load(path)
	require.NoError(t, err, "saved configuration")
	require.Equal(t, current, got.LAN.Interface)
	rollback, err := configstore.Previous(path)
	require.NoError(t, err, "saved rollback")
	require.Equal(t, previous, rollback.LAN.Interface)
	assertMigrationFile(t, path+".previous", migrationPrevious)
}

// Only fixture workers are started. Wait observes each quiescent checkpoint
// without real sleeps, network activity, daemon startup or host probing.
func startMigrationTestWorker(t *testing.T, d *Daemon, activated <-chan struct{}) (context.CancelFunc, <-chan struct{}) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	t.Cleanup(cancel)
	go func() {
		defer close(done)
		d.runConfigMigration(ctx, activated)
	}()
	synctest.Wait()
	return cancel, done
}

func assertMigrationWorker(t *testing.T, d *Daemon, done <-chan struct{}, wantStopped bool) {
	t.Helper()
	synctest.Wait()
	select {
	case <-done:
		if !wantStopped {
			require.FailNow(t, "configuration worker stopped with work pending")
		}
	default:
		if wantStopped {
			require.FailNow(t, "configuration worker did not stop")
		}
	}
	require.True(t, d.mu.TryLock(), "migration retained the daemon mutex across a wait or exit")
	d.mu.Unlock()
}

func TestRunConfigMigrationActivation(t *testing.T) {
	for _, action := range []string{"activate", "confirm legacy", "cancel", "closed", "no work", "already canceled"} {
		t.Run(action, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d, lock, log := migrationTestDaemon(t)
				path := d.opt.ConfigPath
				activated := make(chan struct{})
				switch action {
				case "closed", "no work", "already canceled":
					d.closed = action == "closed"
					d.apply.migrationPending = action != "no work"
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					if action == "already canceled" {
						cancel()
						activated = nil
					} else {
						close(activated)
					}
					done := make(chan struct{})
					go func() { defer close(done); d.runConfigMigration(ctx, activated) }()
					assertMigrationWorker(t, d, done, true)
				default:
					if action == "confirm legacy" {
						d.apply.migrationPending, d.apply.saveDurabilityUncertain = false, true
					}
					cancel, done := startMigrationTestWorker(t, d, activated)
					assertMigrationWorker(t, d, done, false)
					assertMigrationFile(t, path, migrationRoot)
					if action == "confirm legacy" {
						assert.Contains(t, log.String(), migrationChecked, "confirmation should run before activation")
					}
					if action != "cancel" {
						close(activated)
					} else {
						cancel()
					}
					assertMigrationWorker(t, d, done, true)
				}
				if action == "activate" || action == "confirm legacy" {
					assertMigrationSaved(t, d, "lan-current", "lan-previous")
					assert.False(t, d.apply.migrationPending, "migration did not clear pending flag")
					assert.Contains(t, log.String(), migrationDone, "migration did not report completion")
				} else {
					assertMigrationFile(t, path, migrationRoot)
					assertMigrationFile(t, path+".previous", migrationPrevious)
					assert.Empty(t, log.String(), "inactive migration reported work")
				}
				_, err := os.Lstat(lock)
				assert.True(t, os.IsNotExist(err), "installer lock left behind: %v", err)
			})
		})
	}
}

func TestRunConfigMigrationRetriesAndPersists(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, lock, log := migrationTestDaemon(t)
		path := d.opt.ConfigPath
		cfg, err := configstore.Load(path)
		require.NoError(t, err)
		cfg.LAN.Interface = "lan-applied"
		d.cfg, d.apply.unsaved = cfg, cfg
		require.NoError(t, os.MkdirAll(lock, 0o700))
		// The installer lock must be gone before the deferred save begins.
		saved := d.saveConfig
		d.saveConfig = func(path string, cfg *model.Config) error {
			_, err := os.Lstat(lock)
			assert.True(t, os.IsNotExist(err), "deferred save ran with the installer lock present: %v", err)
			return saved(path, cfg)
		}
		_, done := startMigrationTestWorker(t, d, nil)
		const held = "keenproxy-install.lock is already held"
		time.Sleep(time.Second)
		assertMigrationWorker(t, d, done, false)
		assert.Equal(t, 1, strings.Count(log.String(), held), "repeated contention should warn once: %s", log)
		assertMigrationFile(t, path, migrationRoot)
		d.mu.Lock()
		pending := d.apply.migrationPending && d.apply.unsaved != nil
		d.mu.Unlock()
		assert.True(t, pending, "held installer lock cleared pending work")
		require.NoError(t, os.Remove(lock))
		time.Sleep(time.Second - time.Nanosecond)
		assertMigrationWorker(t, d, done, false)
		assertMigrationFile(t, path, migrationRoot)
		time.Sleep(time.Nanosecond)
		assertMigrationWorker(t, d, done, true)
		assertMigrationSaved(t, d, "lan-applied", "lan-current")
		assert.False(t, d.apply.migrationPending, "successful deferred save left pending storage work")
		assert.Nil(t, d.apply.unsaved)
		assert.False(t, d.apply.saveDurabilityUncertain)
	})
}

func TestRunConfigMigrationReportsAndRetriesStorageErrors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, lock, log := migrationTestDaemon(t)
		path := d.opt.ConfigPath
		// Block lock directory creation with a regular file. This is not
		// installer contention and must take the slower retry.
		require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Dir(lock)), 0o700))
		writeMigrationTestFile(t, filepath.Dir(lock), "")
		cancel, done := startMigrationTestWorker(t, d, nil)
		const lockError = "could not acquire keenproxy-install.lock"
		const writeError = "could not validate or write the saved configuration"
		assert.Contains(t, log.String(), lockError, "expected safe lock warning")
		assert.NotContains(t, log.String(), "not a directory", "expected safe lock warning")
		assertMigrationFile(t, path, migrationRoot)
		require.NoError(t, os.Remove(filepath.Dir(lock)))
		const invalid = "[private-fixture"
		writeMigrationTestFile(t, path, invalid)
		time.Sleep(30*time.Second - time.Nanosecond)
		assertMigrationWorker(t, d, done, false)
		assert.NotContains(t, log.String(), writeError, "storage retry ran before its 30-second delay")
		time.Sleep(time.Nanosecond)
		assertMigrationWorker(t, d, done, false)
		assert.Contains(t, log.String(), writeError, "expected safe write warning")
		assert.NotContains(t, log.String(), "private-fixture", "expected safe write warning")
		assertMigrationFile(t, path, invalid)
		assertMigrationFile(t, path+".previous", migrationPrevious)
		_, err := os.Lstat(lock)
		assert.True(t, os.IsNotExist(err), "failed conversion left installer lock behind: %v", err)
		writeMigrationTestFile(t, path, migrationRoot)
		cancel()
		assertMigrationWorker(t, d, done, true)
		assertMigrationFile(t, path, migrationRoot)
	})
}

// This wait uses a real bound: a goroutine blocked on d.mu cannot advance
// synctest time, and reentering that mutex during cancellation is the bug.
func TestRunConfigMigrationCancelsRetryWithDaemonBusy(t *testing.T) {
	d, lock, _ := migrationTestDaemon(t)
	require.NoError(t, os.MkdirAll(lock, 0o700))
	warning := make(migrationTestWarning, 1)
	d.log = slog.New(slog.NewTextHandler(warning, &slog.HandlerOptions{Level: slog.LevelWarn}))
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	// Join after deferred unlock and before the fixture's TempDir cleanup.
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			assert.Fail(t, "configuration migration worker did not stop during cleanup")
		}
	})
	go func() { defer close(done); d.runConfigMigration(ctx, nil) }()
	select {
	case <-warning:
	case <-done:
		require.FailNow(t, "worker stopped instead of retrying the held installer lock")
	case <-time.After(2 * time.Second):
		require.FailNow(t, "worker did not report installer contention")
	}
	require.True(t, d.mu.TryLock(), "daemon mutex was not released before warning about the retry")
	defer d.mu.Unlock()
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "canceling the storage retry waited for the daemon mutex")
	}
	assertMigrationFile(t, d.opt.ConfigPath, migrationRoot)
}

type migrationTestWarning chan struct{}

func (w migrationTestWarning) Write(p []byte) (int, error) {
	select {
	case w <- struct{}{}:
	default:
	}
	return len(p), nil
}

func TestRunConfigMigrationConfirmsManagedWithoutActivation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, lock, log := migrationTestDaemon(t)
		path := d.opt.ConfigPath
		require.NoError(t, configstore.Migrate(path))
		managed, err := os.ReadFile(path)
		require.NoError(t, err)
		require.NoError(t, os.MkdirAll(lock, 0o700))
		d.apply.migrationPending, d.apply.saveDurabilityUncertain = false, true
		var attempts atomic.Int32
		d.confirmManagedConfig = func(path string) (bool, error) {
			if attempts.Add(1) == 1 {
				return true, fmt.Errorf("private-fixture: %w", configstore.ErrDurabilityUncertain)
			}
			return configstore.ConfirmManaged(path)
		}
		_, done := startMigrationTestWorker(t, d, make(chan struct{}))
		d.mu.Lock()
		uncertain := d.apply.saveDurabilityUncertain
		d.mu.Unlock()
		assert.True(t, uncertain, "failed confirmation did not retain uncertain state")
		assert.Equal(t, int32(1), attempts.Load())
		assert.Contains(t, log.String(), "could not confirm the configuration write on disk")
		assert.NotContains(t, log.String(), "private-fixture")
		time.Sleep(30*time.Second - time.Nanosecond)
		assertMigrationWorker(t, d, done, false)
		assert.Equal(t, int32(1), attempts.Load(), "confirmation retried early")
		time.Sleep(time.Nanosecond)
		assertMigrationWorker(t, d, done, true)
		assert.False(t, d.apply.saveDurabilityUncertain, "durability was not confirmed")
		assert.False(t, d.apply.migrationPending)
		assert.Equal(t, int32(2), attempts.Load())
		assert.Contains(t, log.String(), migrationChecked)
		assertMigrationFile(t, path, string(managed))
		assertMigrationSaved(t, d, "lan-current", "lan-previous")
		info, err := os.Stat(lock)
		if assert.NoError(t, err, "confirmation disturbed the installer lock") {
			assert.True(t, info.IsDir(), "confirmation disturbed the installer lock")
		}
	})
}
