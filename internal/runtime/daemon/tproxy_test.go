package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type recoveryFirewall struct {
	fail      bool
	onRestore func()
	deleteErr error
	attempts  int
	inserted  int
	jumps     map[[3]string]bool
	chains    map[[2]string]bool
}

func (r *recoveryFirewall) Run(_ context.Context, input, name string, args ...string) error {
	if name == "iptables-restore" {
		if r.onRestore != nil {
			r.onRestore()
		}
		r.attempts++
		r.inserted = 0
		var table string
		for line := range strings.SplitSeq(input, "\n") {
			if t, ok := strings.CutPrefix(line, "*"); ok {
				table = t
			} else if definition, ok := strings.CutPrefix(line, ":"); ok {
				chain, _, _ := strings.Cut(definition, " ")
				r.chains[[2]string{table, chain}] = true
			}
		}
		return nil
	}
	if name != "iptables" || len(args) < 5 {
		return errors.New("unexpected command")
	}
	key := [3]string{args[2], args[4], args[len(args)-1]}
	switch args[3] {
	case "-C":
		if !r.jumps[key] {
			return errors.New("jump absent")
		}
	case "-I":
		if r.fail && r.inserted != 0 {
			return errors.New("jump insertion failed")
		}
		r.jumps[key] = true
		r.inserted++
	case "-D":
		if r.deleteErr != nil {
			return r.deleteErr
		}
		if !r.jumps[key] {
			return &exec.ExitError{Stderr: []byte("iptables: Bad rule (does a matching rule exist in that chain?).")}
		}
		delete(r.jumps, key)
	case "-X":
		delete(r.chains, [2]string{args[2], args[4]})
	}
	return nil
}

func TestUnavailableSavedTProxyKeepsConfigAndCanRecover(t *testing.T) {
	holdMemoryLimit(t)
	ctx, cancel := context.WithCancel(context.Background())
	cfg := quietConfig(t)
	cfg.Intercept.Mode = model.InterceptTProxy
	cfg.API.NoTokenFrom = []string{"192.0.2.0/24"}
	path := writeSavedConfig(t, cfg)
	original, err := os.ReadFile(path)
	require.NoError(t, err)
	runner := &recoveryFirewall{fail: true, jumps: make(map[[3]string]bool), chains: make(map[[2]string]bool)}
	// Model stale jumps from both modes, with unrelated firewall state.
	staleDNS := [3]string{"nat", "PREROUTING", netfilter.ChainDNS}
	staleTCP := [3]string{"nat", "PREROUTING", netfilter.ChainTCP}
	staleUDP := [3]string{"mangle", "PREROUTING", netfilter.ChainUDP}
	otherJump := [3]string{"nat", "PREROUTING", "OTHER"}
	otherChain := [2]string{"nat", "OTHER"}
	staleChain := [2]string{"mangle", netfilter.ChainUDP}
	runner.jumps[staleDNS], runner.jumps[staleTCP], runner.jumps[staleUDP], runner.jumps[otherJump] = true, true, true, true
	runner.chains[staleChain], runner.chains[otherChain] = true, true
	d := newMemoryDaemon(t, path, runner)
	d.log = slog.New(journal.NewHandler(slog.NewTextHandler(io.Discard, nil), d.Journal(journal.System)))
	blocked := make(chan bool, 1)
	d.opt.OnStartupBlocked = func() {
		blocked <- !runner.jumps[staleDNS] && !runner.jumps[staleTCP] && !runner.jumps[staleUDP] &&
			runner.jumps[otherJump] && runner.chains[staleChain] && runner.chains[otherChain] &&
			d.apply.startupBlocked != nil && d.live.Load() != nil && d.dns == nil
	}
	d.opt.OnStartupActive = func() { assert.Fail(t, "active startup callback fired during blocked startup or later apply") }
	readiness := kmods.TProxyReadiness{State: kmods.TProxyUnavailable, Reason: "target_not_registered"}
	d.tproxyProbe = func(context.Context) kmods.TProxyReadiness { return readiness }
	errC := make(chan error, 1)
	stop := sync.OnceFunc(func() { stopDaemon(t, cancel, errC) })
	t.Cleanup(stop)
	go func() { errC <- d.Run(ctx); close(errC) }()
	select {
	case clean := <-blocked:
		require.True(t, clean, "management-only callback ran before stale jumps were detached or disturbed unrelated state")
	case <-time.After(5 * time.Second):
		require.FailNow(t, "management-only callback did not run")
	}
	startupRevision := d.Config().Revision
	require.NotEmpty(t, startupRevision, "management-only startup must publish a revision")
	assertInactive := func() {
		t.Helper()
		saved := d.Config()
		status := d.Status(ctx)
		require.NotNil(t, saved, "saved mode or management state lost: status=%+v", status)
		require.Equal(t, model.InterceptTProxy, saved.Intercept.Mode, "saved mode or management state lost: saved=%+v status=%+v", saved, status)
		require.Empty(t, status.DNS, "saved mode or management state lost: saved=%+v status=%+v", saved, status)
		require.False(t, status.Firewall, "saved mode or management state lost: saved=%+v status=%+v", saved, status)
		require.True(t, d.TProxyReadiness(ctx).StartupBlocked, "saved mode or management state lost: saved=%+v status=%+v", saved, status)
		require.Len(t, d.NoTokenFrom(), 1, "saved mode or management state lost: saved=%+v status=%+v", saved, status)
		require.Equal(t, startupRevision, saved.Revision, "failed recovery published a new or unsaved configuration")
		require.Equal(t, startupRevision, d.live.Load().Revision, "failed recovery published a new or unsaved configuration")
		require.False(t, status.SavePending, "failed recovery published a new or unsaved configuration")
		_, _, running := d.eng.Outbound(model.TargetDirect)
		assert.False(t, running, "interception engine is running in inactive state")
		require.Len(t, runner.jumps, 1, "inactive firewall left unexpected jumps=%v chains=%v", runner.jumps, runner.chains)
		require.True(t, runner.jumps[otherJump], "inactive firewall left unexpected jumps=%v chains=%v", runner.jumps, runner.chains)
		require.Len(t, runner.chains, 2, "inactive firewall left unexpected jumps=%v chains=%v", runner.jumps, runner.chains)
		require.True(t, runner.chains[staleChain], "inactive firewall left unexpected jumps=%v chains=%v", runner.jumps, runner.chains)
		require.True(t, runner.chains[otherChain], "inactive firewall left unexpected jumps=%v chains=%v", runner.jumps, runner.chains)
	}
	assertInactive()
	assert.Contains(t, lastAudit(t, d, "Start keenProxy without interception"), readiness.Reason, "known TPROXY readiness reason lost")
	_, err = d.PreviousConfig()
	require.ErrorIs(t, err, configstore.ErrNoPrevious, "startup unexpectedly wrote a backup")
	err = d.Apply(ctx, d.Config())
	require.Error(t, err, "unavailable draft executed firewall operations")
	require.Contains(t, err.Error(), readiness.Reason, "unavailable draft executed firewall operations")
	require.Equal(t, 0, runner.attempts, "unavailable draft executed firewall operations")
	redirect := d.Config()
	redirect.Intercept.Mode = model.InterceptRedirect
	redirect.API.NoTokenFrom = []string{"198.51.100.0/24"}
	trustedSaved := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	runner.onRestore = func() {
		assert.Equal(t, trustedSaved, d.NoTokenFrom(), "staged draft changed trusted networks before commit")
	}
	err = d.Apply(ctx, redirect)
	require.Error(t, err, "expected first activation to fail during jump insertion")
	require.Contains(t, err.Error(), "jump insertion failed", "expected first activation to fail during jump insertion")
	assertInactive()
	require.Equal(t, 1, runner.attempts, "failed recovery did not exercise partial installation exactly once")
	require.Equal(t, 1, runner.inserted, "failed recovery did not exercise partial installation exactly once")
	gotAudit := lastAudit(t, d, "Configuration apply failed")
	assert.Contains(t, gotAudit, "interception remains inactive", "failed recovery audit")
	assert.Contains(t, gotAudit, "could not insert firewall jump", "failed recovery audit")
	page := d.Journal(journal.System).Find(journal.Query{Text: "interception remains inactive reason=interception rules"}, nil)
	assert.NotEmpty(t, page.Entries, "system log did not record the inactive recovery state")
	assertPrivateConfigLogs(t, d, "jump insertion failed")
	current, err := os.ReadFile(path)
	require.NoError(t, err, "failed recovery modified persisted config")
	require.Equal(t, original, current, "failed recovery modified persisted config")

	// Stop before starting a transparent socket or changing host policy routing.
	// Both a ready and an inconclusive retry must enter the normal apply path.
	ruleSetDir := d.opt.RuleSetDir
	backup := []byte("# distinct rollback snapshot\nschema_version: 1\n")
	require.NoError(t, os.WriteFile(path+".previous", backup, 0o600))
	d.opt.RuleSetDir = path // An existing file cannot serve as the rule-set directory.
	unavailable := readiness
	for _, state := range []string{kmods.TProxyReady, kmods.TProxyUnknown} {
		readiness = kmods.TProxyReadiness{State: state}
		err := d.RetrySavedTProxy(ctx)
		var pathErr *os.PathError
		require.ErrorAs(t, err, &pathErr, "%s retry did not enter normal Apply", state)
		require.Equal(t, "mkdir", pathErr.Op, "%s retry did not enter normal Apply", state)
		require.Equal(t, path, pathErr.Path, "%s retry did not enter normal Apply", state)
	}
	current, err = os.ReadFile(path)
	require.NoError(t, err, "retry modified the saved YAML")
	require.Equal(t, original, current, "retry modified the saved YAML")
	previousBytes, err := os.ReadFile(path + ".previous")
	require.NoError(t, err, "retry replaced rollback history")
	require.Equal(t, backup, previousBytes, "retry replaced rollback history")
	d.opt.RuleSetDir = ruleSetDir
	readiness = unavailable
	assertInactive()

	runner.fail = false
	memoryBefore := debug.SetMemoryLimit(-1)
	redirect.System.MemoryLimitMiB = new(model.MemoryLimitMiB(250))
	require.NoError(t, os.Rename(path+".previous", path+".held"))
	require.NoError(t, os.Mkdir(path+".previous", 0o700))
	var saveErr *os.PathError
	err = d.Apply(ctx, redirect)
	require.ErrorAs(t, err, &saveErr, "activation did not fail after firewall installation with an unreadable rollback snapshot")
	require.Equal(t, path+".previous", saveErr.Path, "activation did not fail after firewall installation with an unreadable rollback snapshot")
	require.Equal(t, 2, runner.attempts, "activation did not fail after firewall installation with an unreadable rollback snapshot")
	assertInactive()
	require.Equal(t, memoryBefore, debug.SetMemoryLimit(-1), "failed persistence committed memory limit")
	require.Equal(t, trustedSaved, d.NoTokenFrom(), "failed persistence changed trusted networks")
	current, err = os.ReadFile(path)
	require.NoError(t, err, "failed persistence changed saved YAML")
	require.Equal(t, original, current, "failed persistence changed saved YAML")
	require.NoError(t, os.Remove(path+".previous"))
	require.NoError(t, os.Rename(path+".held", path+".previous"))
	require.NoError(t, d.Apply(ctx, redirect), "activate REDIRECT from blocked startup")
	require.NotEqual(t, startupRevision, redirect.Revision, "successful recovery did not stamp the committed configuration")
	require.Equal(t, d.Config().Revision, redirect.Revision, "successful recovery did not stamp the committed configuration")
	status := d.Status(ctx)
	require.Equal(t, string(model.InterceptRedirect), status.Mode, "REDIRECT did not activate and clear blocked state: %+v", status)
	require.NotEmpty(t, status.DNS, "REDIRECT did not activate and clear blocked state: %+v", status)
	require.True(t, status.Firewall, "REDIRECT did not activate and clear blocked state: %+v", status)
	require.False(t, d.TProxyReadiness(ctx).StartupBlocked, "REDIRECT did not activate and clear blocked state: %+v", status)
	require.Equal(t, []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}, d.NoTokenFrom(), "committed access policy")
	require.ErrorIs(t, d.RetrySavedTProxy(ctx), ErrStartupNotBlocked, "active daemon accepted saved retry")
	saved, err := configstore.Load(path)
	require.NoError(t, err, "recovered config not saved")
	require.Equal(t, model.InterceptRedirect, saved.Intercept.Mode, "recovered config not saved")
	previousCfg, err := d.PreviousConfig()
	require.NoError(t, err, "original config was not kept as the previous configuration")
	require.Equal(t, model.InterceptTProxy, previousCfg.Intercept.Mode, "original config was not kept as the previous configuration")

	rejected := d.Config()
	rejected.Intercept.Mode = model.InterceptTProxy
	err = d.Apply(ctx, rejected)
	require.Error(t, err, "rejecting active REDIRECT's new draft attempted rollback")
	require.Contains(t, err.Error(), readiness.Reason, "rejecting active REDIRECT's new draft attempted rollback")
	require.Equal(t, 3, runner.attempts, "rejecting active REDIRECT's new draft attempted rollback")
	status = d.Status(ctx)
	require.Equal(t, string(model.InterceptRedirect), status.Mode, "rejecting a new draft disrupted active REDIRECT: %+v", status)
	require.True(t, status.Firewall, "rejecting a new draft disrupted active REDIRECT: %+v", status)
	stop()
	require.Len(t, runner.jumps, 1, "shutdown disturbed unrelated state or left active jumps=%v chains=%v", runner.jumps, runner.chains)
	require.True(t, runner.jumps[otherJump], "shutdown disturbed unrelated state or left active jumps=%v chains=%v", runner.jumps, runner.chains)
	require.Len(t, runner.chains, 2, "shutdown disturbed unrelated state or left active jumps=%v chains=%v", runner.jumps, runner.chains)
}

func TestActiveStartupSignalsAfterApplyUnderLock(t *testing.T) {
	holdMemoryLimit(t)
	cfg := quietConfig(t)
	cfg.Intercept.Mode = model.InterceptRedirect
	runner := &recoveryFirewall{jumps: make(map[[3]string]bool), chains: make(map[[2]string]bool)}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	active := make(chan bool, 1)
	d.opt.OnStartupActive = func() {
		locked := !d.mu.TryLock()
		ready := locked && d.planOn && d.dns != nil && d.live.Load() != nil
		if !locked {
			d.mu.Unlock()
		}
		select {
		case active <- ready:
		default:
			assert.Fail(t, "active startup callback fired twice")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	errC := make(chan error, 1)
	t.Cleanup(func() { stopDaemon(t, cancel, errC) })
	go func() { errC <- d.Run(ctx); close(errC) }()
	select {
	case ready := <-active:
		require.True(t, ready, "active startup callback fired before interception was working or without the daemon lock")
	case <-time.After(5 * time.Second):
		require.FailNow(t, "active startup callback did not run")
	}
	require.NoError(t, d.Apply(ctx, d.Config()))
	select {
	case <-active:
		require.FailNow(t, "active startup callback fired during Apply")
	default:
	}
}

func TestBlockedStartupDoesNotSignalReadinessIfJumpsRemain(t *testing.T) {
	holdMemoryLimit(t)
	cfg := quietConfig(t)
	cfg.Intercept.Mode = model.InterceptTProxy
	runner := &recoveryFirewall{deleteErr: errors.New("iptables lock unavailable")}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	d.tproxyProbe = func(context.Context) kmods.TProxyReadiness {
		return kmods.TProxyReadiness{State: kmods.TProxyUnavailable}
	}
	d.opt.OnStartupBlocked = func() { assert.Fail(t, "signaled management-only startup despite cleanup failure") }
	require.ErrorIs(t, d.Run(t.Context()), runner.deleteErr, "startup cleanup failure was not reported")
}

func TestBlockedStartupRejectsRetryAndApplyOnShutdown(t *testing.T) {
	holdMemoryLimit(t)
	runCtx, cancel := context.WithCancel(context.Background())
	cfg := quietConfig(t)
	cfg.Intercept.Mode = model.InterceptTProxy
	runner := &recoveryFirewall{}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	blocked := make(chan struct{})
	d.opt.OnStartupBlocked = func() { close(blocked) }
	d.tproxyProbe = func(context.Context) kmods.TProxyReadiness {
		select {
		case <-blocked:
			// Simulate shutdown starting while an accepted retry is in preflight.
			cancel()
			return kmods.TProxyReadiness{State: kmods.TProxyReady}
		default:
			return kmods.TProxyReadiness{State: kmods.TProxyUnavailable}
		}
	}
	errC := make(chan error, 1)
	stop := sync.OnceFunc(func() { stopDaemon(t, cancel, errC) })
	t.Cleanup(stop)
	go func() { errC <- d.Run(runCtx); close(errC) }()
	select {
	case <-blocked:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "daemon did not enter blocked startup")
	}
	err := d.RetrySavedTProxy(t.Context())
	require.Error(t, err, "retry continued after cancellation")
	require.Contains(t, err.Error(), "daemon is stopping", "retry continued after cancellation")
	stop()
	draft := d.Config()
	draft.Intercept.Mode = model.InterceptRedirect
	err = d.Apply(t.Context(), draft)
	require.Error(t, err, "late apply installed interception")
	require.Contains(t, err.Error(), "daemon is stopping", "late apply installed interception")
	require.Equal(t, 0, runner.attempts, "late apply installed interception")
	err = d.RetrySavedTProxy(t.Context())
	require.Error(t, err, "late retry was admitted")
	require.Contains(t, err.Error(), "daemon is stopping", "late retry was admitted")
}

func TestSuccessfulSavedRetryPreservesConfigurationFiles(t *testing.T) {
	holdMemoryLimit(t)
	cfg := quietConfig(t)
	path := writeSavedConfig(t, cfg)
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	original := append([]byte("# preserve this YAML comment\n"), raw...)
	backup := []byte("# distinct rollback snapshot\nschema_version: 1\n")
	require.NoError(t, os.WriteFile(path, original, 0o600))
	require.NoError(t, os.WriteFile(path+".previous", backup, 0o600))
	runner := &recoveryFirewall{jumps: make(map[[3]string]bool), chains: make(map[[2]string]bool)}
	d := newMemoryDaemon(t, path, runner)
	t.Cleanup(d.shutdown)
	// Seed the state a blocked startup hands to recovery, using REDIRECT so
	// this portable test does not need a transparent socket or host routing.
	cfg.Revision = d.nextRevisionLocked()
	savedRevision := cfg.Revision
	d.cfg = cfg
	d.live.Store(cfg)
	activated := make(chan struct{})
	d.apply.startupBlocked = activated
	// A reload can activate the live snapshot only while its storage commit is known.
	d.apply.saveDurabilityUncertain = true
	require.Error(t, d.RetrySavedTProxy(t.Context()), "saved retry activated interception against an unconfirmed root")
	select {
	case <-activated:
		require.FailNow(t, "saved retry released startup before persistence was confirmed")
	default:
	}
	d.apply.saveDurabilityUncertain = false
	require.NoError(t, d.RetrySavedTProxy(t.Context()))
	gotRevision := d.Config().Revision
	require.Equal(t, savedRevision, cfg.Revision, "saved recovery must stamp a new snapshot, not mutate the published one")
	require.NotEmpty(t, gotRevision, "saved recovery must stamp a new snapshot, not mutate the published one")
	require.NotEqual(t, savedRevision, gotRevision, "saved recovery must stamp a new snapshot, not mutate the published one")
	select {
	case <-activated:
	default:
		require.FailNow(t, "successful retry did not release the startup wait")
	}
	status := d.Status(t.Context())
	require.True(t, status.Firewall, "saved retry did not activate interception: %+v", status)
	require.NotEmpty(t, status.DNS, "saved retry did not activate interception: %+v", status)
	require.False(t, d.TProxyReadiness(t.Context()).StartupBlocked, "saved retry did not activate interception: %+v", status)
	for name, want := range map[string][]byte{path: original, path + ".previous": backup} {
		got, err := os.ReadFile(name)
		require.NoError(t, err, "saved retry changed %q", name)
		require.Equal(t, want, got, "saved retry changed %q", name)
	}
}

func TestAmbiguousRecoveryActivationBlocksSavedRetry(t *testing.T) {
	holdMemoryLimit(t)
	cfg := quietConfig(t)
	cfg.Intercept.Mode = model.InterceptRedirect
	cfg.LAN.Interface = "lan-before"
	path := writeSavedConfig(t, cfg)
	runner := &recoveryFirewall{jumps: make(map[[3]string]bool), chains: make(map[[2]string]bool)}
	d := newMemoryDaemon(t, path, runner)
	t.Cleanup(d.shutdown)
	// Seed the state a management-only startup retains: A is live and the
	// first activation is still blocked.
	cfg.Revision = d.nextRevisionLocked()
	d.cfg = cfg
	d.live.Store(cfg)
	activated := make(chan struct{})
	d.apply.startupBlocked = activated

	// The recovery Apply publishes B by rename and then reports an unconfirmed
	// directory sync, so memory is rolled back to A while disk holds B.
	save := d.saveConfig
	d.saveConfig = func(p string, candidate *model.Config) error {
		if err := configstore.Save(p, candidate); err != nil {
			return err
		}
		return configstore.ErrDurabilityUncertain
	}
	draft := cfg.Clone()
	draft.LAN.Interface = "lan-after"
	require.ErrorIs(t, d.Apply(t.Context(), draft), configstore.ErrDurabilityUncertain, "ambiguous recovery apply")
	d.saveConfig = save
	require.Equal(t, "lan-before", d.Config().LAN.Interface, "failed recovery did not retain A")
	gotCfg, err := configstore.Load(path)
	require.NoError(t, err, "published root B not visible")
	require.Equal(t, "lan-after", gotCfg.LAN.Interface, "published root B not visible")
	require.True(t, d.TProxyReadiness(t.Context()).StartupBlocked, "ambiguous save did not retain blocked and unconfirmed state")
	require.True(t, d.Status(t.Context()).SaveDurabilityUncertain, "ambiguous save did not retain blocked and unconfirmed state")

	// Background confirmation observes the durable B and clears uncertainty,
	// but A is still retained in memory and must not be retried.
	d.mu.Lock()
	err = d.confirmConfigStorageLocked()
	d.mu.Unlock()
	require.NoError(t, err)
	require.False(t, d.Status(t.Context()).SaveDurabilityUncertain, "confirmation did not clear the durability warning")
	attempts := runner.attempts
	require.ErrorIs(t, d.RetrySavedTProxy(t.Context()), errRecoveryConfigStale, "saved retry after ambiguous recovery")
	require.Equal(t, attempts, runner.attempts, "saved retry activated the stale configuration")
	require.True(t, d.TProxyReadiness(t.Context()).StartupBlocked, "saved retry activated the stale configuration")
	select {
	case <-activated:
		require.FailNow(t, "stale retry released startup")
	default:
	}
	require.Equal(t, "lan-before", d.Config().LAN.Interface, "retry changed the retained configuration")
	gotCfg, err = configstore.Load(path)
	require.NoError(t, err, "retry changed the durable root")
	require.Equal(t, "lan-after", gotCfg.LAN.Interface, "retry changed the durable root")

	// Only an explicit Apply re-establishes a configuration whose save and
	// retained snapshot agree.
	require.NoError(t, d.Apply(t.Context(), d.Config()), "explicit recovery")
	status := d.Status(t.Context())
	require.True(t, status.Firewall, "explicit Apply did not recover: %+v", status)
	require.False(t, status.SavePending, "explicit Apply did not recover: %+v", status)
	require.False(t, status.SaveDurabilityUncertain, "explicit Apply did not recover: %+v", status)
	require.False(t, d.TProxyReadiness(t.Context()).StartupBlocked, "explicit Apply did not recover: %+v", status)
	gotCfg, err = configstore.Load(path)
	require.NoError(t, err, "explicit Apply did not save A")
	require.Equal(t, "lan-before", gotCfg.LAN.Interface, "explicit Apply did not save A")
	gotCfg, err = configstore.Previous(path)
	require.NoError(t, err, "explicit Apply did not retain B as previous")
	require.Equal(t, "lan-after", gotCfg.LAN.Interface, "explicit Apply did not retain B as previous")
}

func TestTProxyRouteLeaseRegression(t *testing.T) {
	const old, replacement = "release old", "release replacement"
	inspectionErr := errors.New("synthetic route inspection failed")
	releaseErr := errors.New("synthetic owned route release failed")
	acquisitionErr := errors.New("synthetic route acquisition failed")
	wantRoute := netfilter.TProxyRoute{Mark: 0x2000, Table: 172, Interfaces: []string{"br-lan"}}
	oldRoute := netfilter.TProxyRoute{Mark: 0x4000, Table: 171, Interfaces: []string{"br-lan"}}
	tests := []struct {
		name                             string
		legacy, redirect, missingConfig  bool
		noIngress, staleIngress          bool
		owned, pending, ready            bool
		checkErr, releaseErr, acquireErr error
		wantErr                          error
		wantCalls                        []string
		wantOwner                        string
		wantPending                      bool
	}{
		{name: "legacy_idle", legacy: true, missingConfig: true, noIngress: true},
		{name: "native_idle", noIngress: true, wantCalls: []string{"retire legacy"}},
		{name: "legacy_without_ingress_releases_lease", legacy: true, noIngress: true, owned: true, wantCalls: []string{old, "retire legacy"}},
		{name: "native_without_ingress_releases_lease", noIngress: true, owned: true, wantCalls: []string{old, "retire legacy"}},
		{name: "failed_release_without_ingress_stays_pending", noIngress: true, owned: true, releaseErr: releaseErr,
			wantErr: releaseErr, wantCalls: []string{old}, wantOwner: old, wantPending: true},
		{name: "legacy_keeps_matching_lease_without_inspection", legacy: true, owned: true, ready: true, wantOwner: old},
		{name: "legacy_acquires_missing_lease", legacy: true, wantCalls: []string{"acquire"}, wantOwner: replacement},
		{name: "legacy_replaces_lease_with_ineligible_ingress", legacy: true, owned: true, ready: true, staleIngress: true,
			wantCalls: []string{"inspect", old, "acquire"}, wantOwner: replacement},
		{name: "native_replaces_lease_with_ineligible_ingress", owned: true, ready: true, staleIngress: true,
			wantCalls: []string{"inspect", old, "acquire"}, wantOwner: replacement},
		{name: "redirect_skips_even_pending", redirect: true, missingConfig: true,
			owned: true, pending: true, wantOwner: old, wantPending: true},
		{name: "configuration_required", missingConfig: true},
		{name: "inspection_error_preserves_lease", pending: true, owned: true, checkErr: inspectionErr,
			wantErr: inspectionErr, wantCalls: []string{"inspect"}, wantOwner: old, wantPending: true},
		{name: "legacy_reuses_ready_pending_lease", legacy: true, pending: true, owned: true, ready: true,
			wantCalls: []string{"inspect"}, wantOwner: old},
		{name: "readiness_does_not_hide_inspection_error", pending: true, owned: true, ready: true, checkErr: inspectionErr,
			wantErr: inspectionErr, wantCalls: []string{"inspect"}, wantOwner: old},
		{name: "first_acquisition", wantCalls: []string{"acquire"}, wantOwner: replacement},
		{name: "failed_release_stops_acquisition", owned: true, releaseErr: releaseErr,
			wantErr: releaseErr, wantCalls: []string{"inspect", old}, wantOwner: old, wantPending: true},
		{name: "failed_acquisition_owns_neither_lease", pending: true, owned: true, acquireErr: acquisitionErr,
			wantErr: acquisitionErr, wantCalls: []string{"inspect", old, "acquire"}},
		{name: "replacement_is_owned_after_release", pending: true, owned: true,
			wantCalls: []string{"inspect", old, "acquire"}, wantOwner: replacement},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := Daemon{
				interceptionRuntime: interceptionRuntime{
					plan:                netfilter.Plan{Backend: model.FirewallBackendNFTables, Mode: model.InterceptTProxy, FWMark: 0x2000, Interfaces: []string{"br-lan"}},
					routeReleasePending: tt.pending,
				},
			}
			if !tt.missingConfig {
				d.cfg = &model.Config{
					LAN:       model.LAN{Interface: "br-lan", AdditionalInterfaces: []string{"br-wan"}},
					Intercept: model.Intercept{FWMark: 0x8000, RouteTable: 172},
				}
			}
			if tt.legacy {
				d.plan.Backend = model.FirewallBackendIPTables
			}
			if tt.redirect {
				d.plan.Mode = model.InterceptRedirect
			}
			if tt.noIngress {
				d.plan.Interfaces = nil
			}

			var calls []string
			var releaseTried bool
			if tt.owned {
				d.route = oldRoute
				if tt.ready {
					d.route = wantRoute
				}
				if tt.staleIngress {
					d.route.Interfaces = []string{"br-lan", "br-wan"}
				}
				d.routeRelease = func() error {
					calls = append(calls, old)
					if !releaseTried {
						releaseTried = true
						return tt.releaseErr
					}
					return nil
				}
			}
			initialRoute := d.route
			d.checkTProxyRoute = func(route netfilter.TProxyRoute) (bool, error) {
				calls = append(calls, "inspect")
				assert.Equal(t, wantRoute, route, "inspected route")
				return tt.ready, tt.checkErr
			}
			d.acquireTProxyRoute = func(route netfilter.TProxyRoute) (func() error, error) {
				calls = append(calls, "acquire")
				assert.Equal(t, wantRoute, route, "acquired route")
				return func() error {
					calls = append(calls, replacement)
					return nil
				}, tt.acquireErr
			}

			d.retireLegacyTProxyRoute = func(route netfilter.TProxyRoute) error {
				calls = append(calls, "retire legacy")
				assert.Equal(t, netfilter.TProxyRoute{Mark: wantRoute.Mark, Table: wantRoute.Table}, route, "retired route")
				return nil
			}

			err := d.ensureTProxyRouteLocked()
			if tt.name == "configuration_required" {
				assert.EqualError(t, err, "no configuration for the TPROXY route", "missing configuration diagnostic")
			} else if tt.wantErr == nil {
				assert.NoError(t, err, "ensure route error")
			} else {
				assert.ErrorIs(t, err, tt.wantErr, "ensure route error")
			}
			if len(tt.wantCalls) == 0 {
				assert.Empty(t, calls, "route operations")
			} else {
				assert.Equal(t, tt.wantCalls, calls, "route operations")
			}
			wantRecorded := initialRoute
			if tt.wantOwner == replacement {
				wantRecorded = wantRoute
			}
			assert.Equal(t, wantRecorded, d.route, "recorded route")
			assert.Equal(t, tt.wantPending, d.routeReleasePending, "release pending")
			if tt.wantOwner != "" {
				require.NotNil(t, d.routeRelease, "owned release present, want owner %q", tt.wantOwner)
			} else {
				require.Nil(t, d.routeRelease, "owned release present, want no owner")
			}
			if tt.wantOwner != "" {
				before := len(calls)
				err := d.removeRouteLocked()
				assert.NoError(t, err, "cleanup of %q", tt.wantOwner)
				assert.Equal(t, []string{tt.wantOwner}, calls[before:], "cleanup of %q", tt.wantOwner)
				assert.Nil(t, d.routeRelease, "cleanup of %q: lease retained", tt.wantOwner)
				assert.False(t, d.routeReleasePending, "cleanup of %q: pending", tt.wantOwner)
			}
		})
	}
}

func TestApplyRejectsLoopbackTProxyBeforeActivation(t *testing.T) {
	holdMemoryLimit(t)
	for _, savedMode := range []model.InterceptMode{model.InterceptRedirect, model.InterceptTProxy} {
		t.Run("saved "+string(savedMode), func(t *testing.T) {
			saved := quietConfig(t)
			saved.LAN.Interface, saved.Intercept.Mode = "lo", savedMode
			runner := &recoveryFirewall{}
			d := newMemoryDaemon(t, writeSavedConfig(t, saved), runner)
			t.Cleanup(d.shutdown)
			saved.Revision = d.nextRevisionLocked()
			d.cfg = saved
			d.live.Store(saved)
			d.readTopology = func(*model.Config) (topology.Topology, error) {
				assert.Fail(t, "rejected draft reached topology discovery")
				return topology.Topology{}, nil
			}
			draft := d.Config()
			draft.Intercept.Mode = model.InterceptTProxy
			require.ErrorContains(t, d.Apply(t.Context(), draft), "lan.interface: loopback cannot be used with intercept.mode tproxy")
			require.Zero(t, runner.attempts)
			require.Equal(t, savedMode, d.Config().Intercept.Mode)
			require.Equal(t, saved.Revision, d.Config().Revision)
		})
	}
}

// Models one kernel shared by strict readiness, migration and acquisition.
func TestTProxyWithoutIngressRetiresLegacyRouteAndRecovers(t *testing.T) {
	for _, backend := range []string{model.FirewallBackendIPTables, model.FirewallBackendNFTables} {
		for _, reappears := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s legacy rule reappears %t", backend, reappears), func(t *testing.T) {
				d, _ := eventDaemon(t, time.Hour)
				d.routeRelease = nil
				d.cfg.Firewall.Backend, d.cfg.Intercept.Mode = backend, model.InterceptTProxy
				legacy := true
				var scoped []string
				d.checkTProxyRoute = func(netfilter.TProxyRoute) (bool, error) {
					if legacy {
						return false, errors.New("conflicting policy rule already exists")
					}
					return len(scoped) != 0, nil
				}
				d.retireLegacyTProxyRoute = func(route netfilter.TProxyRoute) error {
					assert.Equal(t, d.cfg.Intercept.FWMark, route.Mark)
					assert.Equal(t, d.cfg.Intercept.RouteTable, route.Table)
					legacy = false
					return nil
				}
				d.acquireTProxyRoute = func(route netfilter.TProxyRoute) (func() error, error) {
					legacy, scoped = false, route.Interfaces
					return func() error { scoped = nil; return nil }, nil
				}
				ensure := func(ingress ...string) {
					t.Helper()
					d.plan.Interfaces = ingress
					require.NoError(t, d.ensureTProxyRouteLocked())
				}
				d.plan = netfilter.Plan{Backend: backend, Mode: model.InterceptTProxy, FWMark: d.cfg.Intercept.FWMark}
				ensure()
				require.False(t, legacy, "activation kept the unscoped rule")
				require.Empty(t, scoped)

				legacy = reappears
				ensure("br-lan")
				require.False(t, legacy, "recovery kept the unscoped rule")
				require.Equal(t, []string{"br-lan"}, scoped)
				require.NotNil(t, d.routeRelease)
				require.True(t, d.nativeRouteHealthyLocked())
			})
		}
	}
}

func TestFailedRouteReconciliationIsNotMistakenForThePreviousIngress(t *testing.T) {
	failure := errors.New("synthetic partial reconciliation")
	for _, backend := range []string{model.FirewallBackendIPTables, model.FirewallBackendNFTables} {
		t.Run(backend, func(t *testing.T) {
			d := Daemon{cfg: &model.Config{Intercept: model.Intercept{RouteTable: 120}}}
			d.plan = netfilter.Plan{Backend: backend, Mode: model.InterceptTProxy, FWMark: 0x2000, Interfaces: []string{"br0"}}
			previous := d.plannedTProxyRouteLocked()
			d.route, d.routeLease = previous, &netfilter.TProxyRouteLease{}
			d.routeRelease = func() error { assert.Fail(t, "released a reconcilable lease"); return nil }
			var targets [][]string
			result := failure
			d.reconcileTProxyRoute = func(lease *netfilter.TProxyRouteLease, route netfilter.TProxyRoute) error {
				assert.Same(t, d.routeLease, lease)
				targets = append(targets, route.Interfaces)
				return result
			}

			d.plan.Interfaces = []string{"br0", "br2"}
			require.ErrorIs(t, d.ensureTProxyRouteLocked(), failure)
			d.plan.Interfaces, result = previous.Interfaces, nil
			require.NoError(t, d.ensureTProxyRouteLocked(), "rollback")
			require.Equal(t, [][]string{{"br0", "br2"}, {"br0"}}, targets, "rollback trusted a partly changed lease")
			require.Equal(t, previous, d.route)
		})
	}
}
