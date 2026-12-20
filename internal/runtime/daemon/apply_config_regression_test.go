package daemon

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestApplyStopsBeforeTopologyWhenDaemonStopsDuringPreflight(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	cfg := quietConfig(t)
	runner := &watchdogRunner{missing: true}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)
	require.NoError(t, d.Apply(ctx, cfg))

	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	d.runCtx = runCtx
	d.tproxyProbe = func(context.Context) kmods.TProxyReadiness {
		stop()
		return kmods.TProxyReadiness{State: kmods.TProxyReady}
	}
	d.readTopology = func(*model.Config) (topology.Topology, error) {
		assert.Fail(t, "Apply read topology after the daemon stopped")
		return topology.Topology{}, errors.New("synthetic topology failure")
	}

	next := d.Config()
	next.Intercept.Mode = model.InterceptTProxy
	require.ErrorIs(t, d.Apply(ctx, next), errDaemonStopping)
	got := d.Config()
	require.Equal(t, cfg.Revision, got.Revision, "stopping Apply replaced active interception: revision=%q mode=%s installs=%d", got.Revision, got.Intercept.Mode, runner.applyCalls)
	require.Equal(t, model.InterceptRedirect, got.Intercept.Mode, "stopping Apply replaced active interception: revision=%q mode=%s installs=%d", got.Revision, got.Intercept.Mode, runner.applyCalls)
	require.Equal(t, 1, runner.applyCalls, "stopping Apply replaced active interception: revision=%q mode=%s installs=%d", got.Revision, got.Intercept.Mode, runner.applyCalls)
}

func TestLiveApplyPublishesAfterSaveAndSupersedesDeferredWrite(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	cfg := quietConfig(t)
	cfg.API.NoTokenFrom = []string{"192.0.2.0/24"}
	path := writeSavedConfig(t, cfg)
	d := newMemoryDaemon(t, path, &gateRunner{})
	t.Cleanup(d.shutdown)
	require.NoError(t, d.Apply(ctx, cfg))

	diskFull := errors.New("synthetic disk full")
	var duringSave []netip.Prefix
	d.saveConfig = func(string, *model.Config) error {
		// NoTokenFrom is a lock-free policy read while Apply holds the lock.
		duringSave = d.NoTokenFrom()
		return diskFull
	}
	unsaved := d.Config()
	unsaved.API.NoTokenFrom = []string{"198.51.100.0/24"}
	err := d.Apply(ctx, unsaved)
	require.ErrorIs(t, err, ErrConfigNotSaved, "want a committed configuration with a save error")
	require.ErrorIs(t, err, diskFull, "want a committed configuration with a save error")
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, duringSave, "policy during failing save")
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}, d.NoTokenFrom(), "policy after failing save")
	require.NotEqual(t, cfg.Revision, unsaved.Revision, "unsaved Apply did not publish its new revision and mark the save pending")
	require.Equal(t, d.Config().Revision, unsaved.Revision, "unsaved Apply did not publish its new revision and mark the save pending")
	require.True(t, d.Status(ctx).SavePending, "unsaved Apply did not publish its new revision and mark the save pending")
	saved, err := configstore.Load(path)
	require.NoError(t, err)
	require.Equal(t, []string{"192.0.2.0/24"}, saved.API.NoTokenFrom, "policy on disk after failing save")

	d.saveConfig = func(path string, cfg *model.Config) error {
		duringSave = d.NoTokenFrom()
		return configstore.Save(path, cfg)
	}
	next := d.Config()
	next.API.NoTokenFrom = []string{"203.0.113.0/24"}
	require.NoError(t, d.Apply(ctx, next))
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}, duringSave, "policy during successful save")
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}, d.NoTokenFrom(), "policy after successful save")
	require.NotEqual(t, unsaved.Revision, next.Revision, "saved Apply did not publish its new revision and clear the superseded pending save")
	require.Equal(t, d.Config().Revision, next.Revision, "saved Apply did not publish its new revision and clear the superseded pending save")
	require.False(t, d.Status(ctx).SavePending, "saved Apply did not publish its new revision and clear the superseded pending save")
	saved, err = configstore.Load(path)
	require.NoError(t, err)
	require.Equal(t, []string{"203.0.113.0/24"}, saved.API.NoTokenFrom, "policy on disk after successful save")
}
