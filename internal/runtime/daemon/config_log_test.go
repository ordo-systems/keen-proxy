package daemon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/geoip"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFakeIPSavedRecoveryReportsFailedActivation(t *testing.T) {
	before := quietConfig(t)
	before.LAN.Interface = "lan-before"
	path := writeSavedConfig(t, before)
	d := newMemoryDaemon(t, path, &gateRunner{})
	d.cfg = before
	d.live.Store(before)
	d.apply.startupBlocked = make(chan struct{})
	d.plan.FakeIP = true
	d.plan.Interfaces = []string{"lan-after"}
	d.dns = dnsfront.New(dnsfront.Config{})
	t.Cleanup(func() { _ = d.dns.Close() })
	d.dnsBoundIfIndex, d.topology.PrimaryIfIndex = 42, 42
	draft := before.Clone()
	draft.LAN.Interface = "lan-after"

	// At the final recovery step the store's engine generation is unavailable.
	err := d.finishRecoveryApplyLocked(t.Context(), draft, true)
	const want = "saved configuration, but activation failed; interception remains inactive: FakeIP address book unavailable"
	require.ErrorIs(t, err, engine.ErrFakeIPStore)
	require.NotErrorIs(t, err, ErrConfigNotSaved)
	require.EqualError(t, err, want)
	require.Equal(t, want, configFailureReason(err))
	require.ErrorIs(t, d.RetrySavedTProxy(t.Context()), errRecoveryConfigStale, "could retry the stale retained snapshot")
	saved, err := configstore.Load(path)
	require.NoError(t, err)
	require.Equal(t, draft.LAN.Interface, saved.LAN.Interface, "saved draft not preserved")
	require.Equal(t, before.LAN.Interface, d.Config().LAN.Interface, "retained snapshot not preserved")

	const privatePath = "fixture-private-address-book-path"
	wrapped := &savedRecoveryActivationError{cause: fmt.Errorf("%w: %s", engine.ErrFakeIPStore, privatePath)}
	require.EqualError(t, wrapped, want, "partial-result error disclosed a raw cause")
	require.Equal(t, want, configFailureReason(wrapped), "audit reason disclosed a raw cause")
}

func TestConfigFailureReasonNamesGeoIPRejection(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"shared search tree", geoip.ErrTooManyNetworks},
		{"oversized database", geoip.ErrDatabaseTooLarge},
		{"malformed search tree", geoip.ErrInvalidTree},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.err.Error(), configFailureReason(fmt.Errorf("write country sets: %w", tc.err)))
		})
	}
}

func assertPrivateConfigLogs(t *testing.T, d *Daemon, private ...string) {
	t.Helper()
	for _, kind := range []journal.Kind{journal.System, journal.Audit} {
		for _, text := range private {
			assert.Empty(t, d.Journal(kind).Find(journal.Query{Text: text}, nil).Entries, "%s retained private error text", kind)
		}
	}
}

type failedRestoreSequence struct {
	gateRunner
	errs []error
}

func (r *failedRestoreSequence) Run(ctx context.Context, input, name string, args ...string) error {
	if name == "iptables-restore" && len(r.errs) != 0 {
		err := r.errs[0]
		r.errs = r.errs[1:]
		return err
	}
	return r.gateRunner.Run(ctx, input, name, args...)
}

func TestApplyLogPrivacy(t *testing.T) {
	const invalidMode = "fixture-invalid-mode"
	for _, tc := range []struct {
		name, want string
		rbFails    bool
	}{
		{name: "restored", want: "previous configuration restored"},
		{name: "restore failure", want: "rollback also failed: interception rules", rbFails: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			holdMemoryLimit(t)
			ctx := t.Context()
			runner := &failedRestoreSequence{}
			d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), runner)
			t.Cleanup(d.shutdown)
			d.log = slog.New(journal.NewHandler(slog.NewTextHandler(io.Discard, nil), d.Journal(journal.System)))
			require.NoError(t, d.Apply(ctx, quietConfig(t)), "initial apply")

			bad := d.Config()
			bad.Intercept.Mode = invalidMode
			require.ErrorContains(t, d.Apply(ctx, bad), invalidMode, "editor lost field validation")
			assert.Contains(t, lastAudit(t, d, "Configuration rejected"), "validate configuration", "validation stage missing")

			draftErr, rbErr := errors.New("fixture-draft-detail"), errors.New("fixture-rollback-detail")
			runner.errs = []error{draftErr}
			if tc.rbFails {
				runner.errs = append(runner.errs, rbErr)
			}
			draft := d.Config()
			draft.DNS.BypassSources = []string{"192.0.2.10"}
			require.ErrorIs(t, d.Apply(ctx, draft), draftErr, "expected draft activation failure")
			details := lastAudit(t, d, "Configuration apply failed")
			assert.Contains(t, details, "interception rules", "Apply stage lost")
			assert.Contains(t, details, tc.want, "recovery state lost")
			log := d.Journal(journal.System)
			assert.NotEmpty(t, log.Find(journal.Query{Text: "restoring previous configuration reason=interception rules"}, nil).Entries, "system log did not record the failed stage and attempted recovery")
			messages := log.Find(journal.Query{Text: "rollback also failed reason=interception rules"}, nil)
			if tc.rbFails {
				assert.NotEmpty(t, messages.Entries, "system log gave the wrong rollback outcome")
			} else {
				assert.Empty(t, messages.Entries, "system log gave the wrong rollback outcome")
			}
			assertPrivateConfigLogs(t, d, invalidMode, draftErr.Error(), rbErr.Error())
		})
	}
}

func TestDeferredSaveLogPrivacy(t *testing.T) {
	holdMemoryLimit(t)
	const private = "fixture-private-field"
	path := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte("schema_version: 2\n"+private+": value\n"), 0o600))
	d := newMemoryDaemon(t, path, &gateRunner{})
	t.Cleanup(d.shutdown)
	var debugLogs bytes.Buffer
	d.log = slog.New(journal.NewHandler(slog.NewTextHandler(&debugLogs, &slog.HandlerOptions{Level: slog.LevelDebug}), d.Journal(journal.System)))
	err := d.Apply(t.Context(), quietConfig(t))
	require.ErrorIs(t, err, ErrConfigNotSaved, "expected a rejected storage write after Apply")
	require.ErrorContains(t, err, private, "expected a rejected storage write after Apply")
	assert.Contains(t, lastAudit(t, d, "Configuration applied but not saved"), "configuration data or storage check failed", "save diagnostic lost")
	d.mu.Lock()
	d.retryPersistLocked()
	d.mu.Unlock()
	logs := debugLogs.String()
	assert.Contains(t, logs, "configuration still not saved", "missing debug diagnostic")
	assert.NotContains(t, logs, private, "unsafe debug diagnostic")
	assert.Empty(t, d.Journal(journal.System).Find(journal.Query{Text: "configuration still not saved"}, nil).Entries, "debug retry unexpectedly entered the System journal")
	assertPrivateConfigLogs(t, d, private)
}
