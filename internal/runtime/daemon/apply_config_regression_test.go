package daemon

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
)

func TestApplyStopsBeforeTopologyWhenDaemonStopsDuringPreflight(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	cfg := quietConfig(t)
	runner := &watchdogRunner{missing: true}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)
	if err := d.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}

	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	d.runCtx = runCtx
	d.tproxyProbe = func(context.Context) kmods.TProxyReadiness {
		stop()
		return kmods.TProxyReadiness{State: kmods.TProxyReady}
	}
	d.readTopology = func(*model.Config) (topology.Topology, error) {
		t.Error("Apply read topology after the daemon stopped")
		return topology.Topology{}, errors.New("synthetic topology failure")
	}

	next := d.Config()
	next.Intercept.Mode = model.InterceptTProxy
	if err := d.Apply(ctx, next); !errors.Is(err, errDaemonStopping) {
		t.Fatalf("Apply returned %v, want daemon stopping", err)
	}
	if got := d.Config(); got.Revision != cfg.Revision || got.Intercept.Mode != model.InterceptRedirect || runner.applyCalls != 1 {
		t.Fatalf("stopping Apply replaced active interception: revision=%q mode=%s installs=%d",
			got.Revision, got.Intercept.Mode, runner.applyCalls)
	}
}

func TestLiveApplyPublishesAfterSaveAndSupersedesDeferredWrite(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	cfg := quietConfig(t)
	cfg.API.NoTokenFrom = []string{"192.0.2.0/24"}
	path := writeSavedConfig(t, cfg)
	d := newMemoryDaemon(t, path, &gateRunner{})
	t.Cleanup(d.shutdown)
	if err := d.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}

	diskFull := errors.New("synthetic disk full")
	var duringSave []netip.Prefix
	d.saveConfig = func(string, *model.Config) error {
		// NoTokenFrom is a lock-free policy read while Apply holds the lock.
		duringSave = d.NoTokenFrom()
		return diskFull
	}
	unsaved := d.Config()
	unsaved.API.NoTokenFrom = []string{"198.51.100.0/24"}
	if err := d.Apply(ctx, unsaved); !errors.Is(err, ErrConfigNotSaved) || !errors.Is(err, diskFull) {
		t.Fatalf("Apply returned %v, want a committed configuration with a save error", err)
	}
	if want := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}; !slices.Equal(duringSave, want) {
		t.Errorf("policy during failing save = %v, want %v", duringSave, want)
	}
	if want := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}; !slices.Equal(d.NoTokenFrom(), want) {
		t.Errorf("policy after failing save = %v, want %v", d.NoTokenFrom(), want)
	}
	if unsaved.Revision == cfg.Revision || unsaved.Revision != d.Config().Revision || !d.Status(ctx).SavePending {
		t.Fatal("unsaved Apply did not publish its new revision and mark the save pending")
	}
	saved, err := configstore.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(saved.API.NoTokenFrom, []string{"192.0.2.0/24"}) {
		t.Fatalf("policy on disk after failing save = %v", saved.API.NoTokenFrom)
	}

	d.saveConfig = func(path string, cfg *model.Config) error {
		duringSave = d.NoTokenFrom()
		return configstore.Save(path, cfg)
	}
	next := d.Config()
	next.API.NoTokenFrom = []string{"203.0.113.0/24"}
	if err := d.Apply(ctx, next); err != nil {
		t.Fatal(err)
	}
	if want := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}; !slices.Equal(duringSave, want) {
		t.Errorf("policy during successful save = %v, want %v", duringSave, want)
	}
	if want := []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}; !slices.Equal(d.NoTokenFrom(), want) {
		t.Errorf("policy after successful save = %v, want %v", d.NoTokenFrom(), want)
	}
	if next.Revision == unsaved.Revision || next.Revision != d.Config().Revision || d.Status(ctx).SavePending {
		t.Fatal("saved Apply did not publish its new revision and clear the superseded pending save")
	}
	saved, err = configstore.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(saved.API.NoTokenFrom, []string{"203.0.113.0/24"}) {
		t.Fatalf("policy on disk after successful save = %v", saved.API.NoTokenFrom)
	}
}
