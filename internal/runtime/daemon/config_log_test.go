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
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/geoip"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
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
	if !errors.Is(err, engine.ErrFakeIPStore) || errors.Is(err, ErrConfigNotSaved) || err.Error() != want || configFailureReason(err) != want {
		t.Fatalf("unexpected returned/auditable outcome: %v", err)
	}
	if err := d.RetrySavedTProxy(t.Context()); !errors.Is(err, errRecoveryConfigStale) {
		t.Fatalf("could retry the stale retained snapshot: %v", err)
	}
	if saved, err := configstore.Load(path); err != nil || saved.LAN.Interface != draft.LAN.Interface ||
		d.Config().LAN.Interface != before.LAN.Interface {
		t.Fatalf("saved draft or retained snapshot not preserved: %v", err)
	}

	const privatePath = "fixture-private-address-book-path"
	wrapped := &savedRecoveryActivationError{cause: fmt.Errorf("%w: %s", engine.ErrFakeIPStore, privatePath)}
	if wrapped.Error() != want || configFailureReason(wrapped) != want {
		t.Fatalf("partial-result error or audit reason disclosed a raw cause: %v", wrapped)
	}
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
			if got := configFailureReason(fmt.Errorf("write country sets: %w", tc.err)); got != tc.err.Error() {
				t.Fatalf("reason = %q, want %q", got, tc.err.Error())
			}
		})
	}
}

func assertPrivateConfigLogs(t *testing.T, d *Daemon, private ...string) {
	t.Helper()
	for _, kind := range []journal.Kind{journal.System, journal.Audit} {
		for _, text := range private {
			if page := d.Journal(kind).Find(journal.Query{Text: text}, nil); len(page.Entries) != 0 {
				t.Errorf("%s retained private error text: %+v", kind, page.Entries[0])
			}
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
			if err := d.Apply(ctx, quietConfig(t)); err != nil {
				t.Fatalf("initial apply: %v", err)
			}

			bad := d.Config()
			bad.Intercept.Mode = invalidMode
			if err := d.Apply(ctx, bad); err == nil || !strings.Contains(err.Error(), invalidMode) {
				t.Fatalf("editor lost field validation: %v", err)
			}
			if details := lastAudit(t, d, "Configuration rejected"); !strings.Contains(details, "validate configuration") {
				t.Errorf("validation stage missing: %q", details)
			}

			draftErr, rbErr := errors.New("fixture-draft-detail"), errors.New("fixture-rollback-detail")
			runner.errs = []error{draftErr}
			if tc.rbFails {
				runner.errs = append(runner.errs, rbErr)
			}
			draft := d.Config()
			draft.DNS.BypassSources = []string{"192.0.2.10"}
			if err := d.Apply(ctx, draft); !errors.Is(err, draftErr) {
				t.Fatalf("expected draft activation failure, got %v", err)
			}
			if details := lastAudit(t, d, "Configuration apply failed"); !strings.Contains(details, "interception rules") || !strings.Contains(details, tc.want) {
				t.Errorf("Apply stage or recovery state lost: %q", details)
			}
			log := d.Journal(journal.System)
			if messages := log.Find(journal.Query{Text: "restoring previous configuration reason=interception rules"}, nil); len(messages.Entries) == 0 {
				t.Error("system log did not record the failed stage and attempted recovery")
			}
			if messages := log.Find(journal.Query{Text: "rollback also failed reason=interception rules"}, nil); (len(messages.Entries) != 0) != tc.rbFails {
				t.Errorf("system log gave the wrong rollback outcome: %+v", messages.Entries)
			}
			assertPrivateConfigLogs(t, d, invalidMode, draftErr.Error(), rbErr.Error())
		})
	}
}

func TestDeferredSaveLogPrivacy(t *testing.T) {
	holdMemoryLimit(t)
	const private = "fixture-private-field"
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("schema_version: 2\n"+private+": value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d := newMemoryDaemon(t, path, &gateRunner{})
	t.Cleanup(d.shutdown)
	var debugLogs bytes.Buffer
	d.log = slog.New(journal.NewHandler(slog.NewTextHandler(&debugLogs, &slog.HandlerOptions{Level: slog.LevelDebug}), d.Journal(journal.System)))
	if err := d.Apply(t.Context(), quietConfig(t)); !errors.Is(err, ErrConfigNotSaved) || !strings.Contains(err.Error(), private) {
		t.Fatalf("expected a rejected storage write after Apply, got %v", err)
	}
	if details := lastAudit(t, d, "Configuration applied but not saved"); !strings.Contains(details, "configuration data or storage check failed") {
		t.Errorf("save diagnostic lost: %q", details)
	}
	d.mu.Lock()
	d.retryPersistLocked()
	d.mu.Unlock()
	if logs := debugLogs.String(); !strings.Contains(logs, "configuration still not saved") || strings.Contains(logs, private) {
		t.Errorf("unsafe or missing debug diagnostic: %s", logs)
	}
	if page := d.Journal(journal.System).Find(journal.Query{Text: "configuration still not saved"}, nil); len(page.Entries) != 0 {
		t.Error("debug retry unexpectedly entered the System journal")
	}
	assertPrivateConfigLogs(t, d, private)
}
