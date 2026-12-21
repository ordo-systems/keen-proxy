package kmods

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUpdateGuardKernelRegistrationUsesEnabledFamilies(t *testing.T) {
	root := fstest.MapFS{
		"proc/net/ip_tables_names":              {Data: []byte("nat\nfilter\n")},
		"proc/net/ip_tables_matches":            {Data: []byte("comment\nconntrack\n")},
		"proc/net/ip6_tables_names":             {Data: []byte("filter\n")},
		"proc/net/ip6_tables_matches":           {},
		"proc/sys/net/ipv6/conf/all/forwarding": {Data: []byte("0\n")},
		"proc/sys/net/ipv6/conf/lan/forwarding": {Data: []byte("0\n")},
	}
	ipv6, known := ipv6Forwarding(root)
	got := guardRegistrations(root, ipv6, known)
	require.Equal(t, "registered", got.IPv4, "IPv4-only guard: %+v", got)
	require.Equal(t, "not_required", got.IPv6, "IPv4-only guard: %+v", got)
	require.Equal(t, "registered", got.combined(), "IPv4-only guard: %+v", got)

	root["proc/sys/net/ipv6/conf/lan/forwarding"].Data = []byte("1\n")
	ipv6, known = ipv6Forwarding(root)
	got = guardRegistrations(root, ipv6, known)
	require.Equal(t, "registered", got.IPv4, "guard with IPv6 forwarding on a LAN interface: %+v", got)
	require.Equal(t, "unregistered", got.IPv6, "guard with IPv6 forwarding on a LAN interface: %+v", got)
	require.Equal(t, "unregistered", got.combined(), "guard with IPv6 forwarding on a LAN interface: %+v", got)

	delete(root, "proc/net/ip6_tables_matches")
	root["proc/net/ip_tables_matches"].Data = nil
	got = guardRegistrations(root, ipv6, known)
	require.Equal(t, "unregistered", got.IPv4, "IPv4 evidence lost when IPv6 inventory cannot be read: %+v", got)
	require.Equal(t, "unknown", got.IPv6, "IPv4 evidence lost when IPv6 inventory cannot be read: %+v", got)
	require.Equal(t, "unknown", got.combined(), "IPv4 evidence lost when IPv6 inventory cannot be read: %+v", got)
}

func TestKernelModuleLoadRequiresEligibilityAndRegistration(t *testing.T) {
	for _, tc := range []struct {
		name        string
		target      string
		noTargets   bool
		autoload    bool
		listed      bool
		openErr     error
		permitted   bool
		register    bool
		loadErr     error
		wantLoad    bool
		wantRefusal bool
		wantError   string
	}{
		{name: "already registered", target: "TPROXY\n"},
		{name: "loaded but unregistered", listed: true, wantRefusal: true, wantError: "already loaded"},
		{name: "missing file", openErr: fs.ErrNotExist, wantRefusal: true, wantError: "file not found"},
		{name: "unverifiable file", openErr: fs.ErrPermission, wantRefusal: true, wantError: "could not be verified"},
		{name: "without capability", wantRefusal: true, wantError: "not permitted"},
		{name: "empty inventory permits recovery", permitted: true, register: true, wantLoad: true},
		{name: "wrong facility after load", permitted: true, wantLoad: true, wantError: "did not report"},
		{name: "kernel rejection", permitted: true, loadErr: fs.ErrPermission, wantLoad: true, wantError: "permission denied"},
		{name: "startup loads with deferred registration evidence", noTargets: true, autoload: true, permitted: true, wantLoad: true},
		{name: "already loaded on boot but inventory unavailable", noTargets: true, autoload: true, listed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := fstest.MapFS{
				ipv4Targets[1:]:   {Data: []byte(tc.target)},
				kernelModules[1:]: {},
			}
			if tc.noTargets {
				delete(root, ipv4Targets[1:])
			}
			if tc.listed {
				root[kernelModules[1:]].Data = []byte("xt_TPROXY 1 0 - Live 0x00\n")
			}
			firmware, err := os.CreateTemp(t.TempDir(), "*.ko")
			require.NoError(t, err)
			defer firmware.Close()
			open := func(_, _ string) (*os.File, error) {
				if tc.openErr != nil {
					return nil, tc.openErr
				}
				return os.Open(firmware.Name())
			}
			loaded := false
			verified, err := loadKernelModule(t.Context(), root, "4.9-ndm-5", "xt_TPROXY", tproxyRegistration, open, func() bool { return tc.permitted }, func(f *os.File) error {
				loaded = true
				require.Equal(t, firmware.Name(), f.Name(), "unexpected module descriptor")
				if tc.register {
					root[ipv4Targets[1:]].Data = []byte("TPROXY\n")
				}
				return tc.loadErr
			}, tc.autoload)
			require.Equal(t, tc.wantLoad, loaded, "load called")
			require.Equal(t, tc.register, verified, "registration verified after load")
			if tc.wantRefusal {
				require.ErrorIs(t, err, ErrModuleNotLoadable)
			} else {
				require.NotErrorIs(t, err, ErrModuleNotLoadable)
			}
			if tc.wantError == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.wantError)
			}
		})
	}
}

func TestCanceledKernelModuleLoadDoesNotProbe(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := loadKernelModule(ctx, nil, "4.9-ndm-5", "xt_TPROXY", tproxyRegistration, nil, nil, nil, false)
	require.ErrorIs(t, err, context.Canceled, "want cancellation")
}

func TestModulePlatformReleasePreservesAutoloadCancellation(t *testing.T) {
	const (
		release = "4.9-ndm-5\n"
		legacy  = "iptables v1.4.21\n"
	)
	signalKilled := errors.New("signal: killed")
	for _, tc := range []struct {
		name        string
		autoload    bool
		release     string
		version     string
		versionErr  error
		cancel      bool
		wantRelease string
		wantErr     error
	}{
		{name: "autoload reports parent cancellation over killed command error", autoload: true, release: release, versionErr: signalKilled, cancel: true, wantErr: context.Canceled},
		{name: "autoload keeps not loadable on live-parent timeout", autoload: true, release: release, versionErr: context.DeadlineExceeded, wantErr: ErrModuleNotLoadable},
		{name: "autoload keeps unsupported for non-Keenetic release", autoload: true, release: "6.6.119\n", wantErr: ErrModuleAutoloadUnsupported},
		{name: "autoload keeps unsupported for non-legacy iptables", autoload: true, release: release, version: "iptables v1.8.10 (nf_tables)\n", wantErr: ErrModuleAutoloadUnsupported},
		{name: "manual keeps not loadable after cancellation", autoload: false, release: release, versionErr: signalKilled, cancel: true, wantErr: ErrModuleNotLoadable},
		{name: "manual keeps not loadable on platform failure", autoload: false, release: release, versionErr: fs.ErrPermission, wantErr: ErrModuleNotLoadable},
		{name: "autoload resolves legacy Keenetic release", autoload: true, release: release, version: legacy, wantRelease: "4.9-ndm-5"},
		{name: "manual resolves legacy Keenetic release", autoload: false, release: release, version: legacy, wantRelease: "4.9-ndm-5"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			readFile := func(path string) ([]byte, error) {
				require.Equal(t, kernelRelease, path, "unexpected file read")
				return []byte(tc.release), nil
			}
			version := func(_ context.Context, name string) ([]byte, error) {
				require.Equal(t, "fixture-iptables", name, "unexpected version command")
				if tc.cancel {
					cancel()
				}
				return []byte(tc.version), tc.versionErr
			}
			gotRelease, err := modulePlatformRelease(ctx, "fixture-iptables", tc.autoload, readFile, version)
			require.Equal(t, tc.wantRelease, gotRelease)
			if tc.wantErr == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tc.wantErr)
			}
		})
	}
}

func TestKernelModuleAutoloadEnrollmentRequiresRegistrationAndFirmware(t *testing.T) {
	for _, tc := range []struct {
		registration string
		loaded       bool
		firmwareErr  error
		wantOpen     bool
		wantAutoload bool
		wantFirmware bool
	}{
		{registration: moduleRegistered, wantOpen: true, wantAutoload: true, wantFirmware: true},
		{registration: moduleRegistered, wantOpen: true, firmwareErr: fs.ErrNotExist},
		{registration: moduleRegistered, wantOpen: true, firmwareErr: fs.ErrPermission},
		{registration: moduleUnregistered, wantOpen: true, wantFirmware: true},
		{registration: moduleUnregistered, loaded: true, wantOpen: true, wantFirmware: true},
		{registration: moduleUnregistered, loaded: true, wantOpen: true, firmwareErr: fs.ErrNotExist},
		{registration: moduleUnregistered, loaded: true, wantOpen: true, firmwareErr: fs.ErrPermission},
		{registration: ModuleUnknown},
	} {
		root := fstest.MapFS{kernelModules[1:]: {}}
		if tc.loaded {
			root[kernelModules[1:]].Data = []byte("xt_comment 1 0 - Live 0x00\n")
		}
		opened := false
		status := moduleStatus(root, "4.9-ndm-5", "xt_comment", tc.registration, func(release, name string) (*os.File, error) {
			opened = true
			require.Equal(t, "4.9-ndm-5", release, "unexpected firmware descriptor release")
			require.Equal(t, "xt_comment", name, "unexpected firmware descriptor name")
			if tc.firmwareErr != nil {
				return nil, tc.firmwareErr
			}
			return os.Open(os.DevNull)
		}, func() bool { return true })
		assert.Equal(t, tc.wantOpen, opened, "%+v: opened descriptor", tc)
		assert.Equal(t, tc.wantAutoload, status.CanAutoload, "%+v: status=%+v", tc, status)
		assert.Equal(t, tc.wantFirmware, status.FirmwarePresent, "%+v: status=%+v", tc, status)
		if tc.loaded {
			assert.Equal(t, moduleLoadedUnregistered, status.State, "%+v: status=%+v", tc, status)
			assert.False(t, status.CanLoad, "%+v: status=%+v", tc, status)
		}
		if tc.registration == moduleRegistered {
			assert.Equal(t, moduleRegistered, status.State, "%+v: status=%+v", tc, status)
		}
	}
}

func TestUpdateGuardReportsFirmwareWhenOneFamilyIsKnownUnregistered(t *testing.T) {
	for _, tc := range []struct {
		families     GuardFamilies
		firmwareErr  error
		wantFirmware bool
	}{
		{families: GuardFamilies{IPv4: moduleUnregistered, IPv6: ModuleUnknown}, wantFirmware: true},
		{families: GuardFamilies{IPv4: ModuleUnknown, IPv6: moduleUnregistered}, wantFirmware: true},
		{families: GuardFamilies{IPv4: moduleUnregistered, IPv6: ModuleUnknown}, firmwareErr: fs.ErrNotExist},
		{families: GuardFamilies{IPv4: moduleRegistered, IPv6: ModuleUnknown}},
	} {
		open := func(string, string) (*os.File, error) {
			if tc.firmwareErr != nil {
				return nil, tc.firmwareErr
			}
			return os.Open(os.DevNull)
		}
		status := guardModuleStatus(nil, "4.9-ndm-5", tc.families, open, func() bool { return true })
		assert.Equal(t, ModuleUnknown, status.State, "%+v: unexpected diagnostic evidence %+v", tc, status)
		assert.False(t, status.CanLoad, "%+v: unexpected diagnostic evidence %+v", tc, status)
		assert.False(t, status.CanAutoload, "%+v: unexpected diagnostic evidence %+v", tc, status)
		assert.Equal(t, tc.wantFirmware, status.FirmwarePresent, "%+v: unexpected diagnostic evidence %+v", tc, status)
	}
}

func TestGuardKernelModuleBootWithMissingFilterInventory(t *testing.T) {
	for _, tc := range []struct {
		name         string
		autoload     bool
		modules      string
		noModules    bool
		afterMatches string
		openErr      error
		wantLoad     bool
		wantVerified bool
		wantErr      string
	}{
		{name: "temporary load stays strict", wantErr: "could not be verified"},
		{name: "module already present", autoload: true, modules: "xt_comment 1 0 - Live 0x00\n"},
		{name: "module inventory unavailable", autoload: true, noModules: true, wantErr: "could not be verified"},
		{name: "current firmware missing", autoload: true, openErr: fs.ErrNotExist, wantErr: "file not found"},
		{name: "load without inventing registration", autoload: true, wantLoad: true},
		{name: "load with registration", autoload: true, afterMatches: "comment\n", wantLoad: true, wantVerified: true},
		{name: "confirmed missing match is a failure", autoload: true, afterMatches: "other\n", wantLoad: true, wantErr: "did not report"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := fstest.MapFS{
				kernelModules[1:]:          {Data: []byte(tc.modules)},
				"proc/net/ip_tables_names": {Data: []byte("nat\n")},
			}
			if tc.noModules {
				delete(root, kernelModules[1:])
			}
			opened := false
			open := func(release, name string) (*os.File, error) {
				opened = true
				require.Equal(t, "4.9-ndm-5", release, "unexpected firmware descriptor release")
				require.Equal(t, "xt_comment", name, "unexpected firmware descriptor name")
				if tc.openErr != nil {
					return nil, tc.openErr
				}
				return os.Open(os.DevNull)
			}
			loaded := false
			load := func(file *os.File) error {
				loaded = true
				require.Equal(t, os.DevNull, file.Name(), "incorrect descriptor")
				if tc.afterMatches != "" {
					root["proc/net/ip_tables_names"].Data = []byte("nat\nfilter\n")
					root["proc/net/ip_tables_matches"] = &fstest.MapFile{Data: []byte(tc.afterMatches)}
				}
				return nil
			}
			verified, err := loadKernelModule(t.Context(), root, "4.9-ndm-5", "xt_comment", guardAutoloadRegistration, open, func() bool { return true }, load, tc.autoload)
			require.Equal(t, tc.wantLoad || tc.openErr != nil, opened, "opened")
			require.Equal(t, tc.wantLoad, loaded, "loaded")
			require.Equal(t, tc.wantVerified, verified, "verified")
			if tc.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.wantErr)
			}
			if tc.afterMatches == "" {
				require.Equal(t, ModuleUnknown, guardRegistrations(root, false, true).combined(), "guard boot changed unknown registration evidence")
			}
		})
	}
}

func TestKernelModuleEntryPointsRejectFictionalFeature(t *testing.T) {
	const feature = "synthetic-option"
	const wantVerified = false

	assert.Same(t, ErrModuleNotLoadable, Load(t.Context(), "", feature))
	verified, err := Autoload(t.Context(), "", feature)
	assert.Equal(t, wantVerified, verified)
	assert.Same(t, ErrModuleNotLoadable, err)
}
