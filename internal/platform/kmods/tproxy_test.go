package kmods

import (
	"context"
	"io/fs"
	"os"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTProxyReadiness(t *testing.T) {
	const (
		keenetic = "4.9-ndm-5\n"
		openwrt  = "6.6.119\n"
		legacy   = "iptables v1.4.21\n"
		nft      = "iptables v1.8.10 (nf_tables)\n"
		present  = "REDIRECT\nTPROXY\n"
		absent   = "REDIRECT\nMY_TPROXY\n"
	)
	unknown := TProxyReadiness{State: TProxyUnknown, Reason: TProxyProbeFailed}
	targetMissing := TProxyReadiness{State: TProxyUnavailable, Reason: "target_not_registered"}
	unverified := TProxyReadiness{State: TProxyUnknown}
	tests := []struct {
		name, release, version string
		versionErr             error
		targets                string
		missingTargets         bool
		moduleFile             bool
		modules                string
		missingModules         bool
		tables                 string
		missingTables          bool
		want                   TProxyReadiness
		readsVersion           bool
	}{
		{name: "Keenetic with failed version command", release: keenetic, versionErr: fs.ErrPermission, want: unknown, readsVersion: true},
		{name: "Keenetic without registered target", release: keenetic, version: legacy, targets: absent, want: targetMissing, readsVersion: true},
		{name: "Keenetic with unloaded firmware module", release: keenetic, version: legacy, targets: absent, moduleFile: true, modules: "xt_socket 8600 1 - Live 0x0\n", want: TProxyReadiness{State: TProxyUnavailable, Reason: "module_not_loaded"}, readsVersion: true},
		{name: "Keenetic with listed module but absent target", release: keenetic, version: legacy, targets: absent, moduleFile: true, modules: "xt_TPROXY 8600 0 - Live 0x0\n", want: targetMissing, readsVersion: true},
		{name: "Keenetic with unreadable modules list", release: keenetic, version: legacy, targets: absent, moduleFile: true, missingModules: true, want: targetMissing, readsVersion: true},
		{name: "Keenetic with empty targets", release: keenetic, version: legacy, targets: "\n", want: unknown, readsVersion: true},
		{name: "Keenetic with missing targets", release: keenetic, version: legacy, missingTargets: true, want: unknown, readsVersion: true},
		{name: "Keenetic with ready legacy backend", release: "4.9.337-ndm-5\n", version: "iptables v1.8.10 (legacy)\n", targets: present, tables: "nat\n mangle\n", want: TProxyReadiness{State: TProxyReady}, readsVersion: true},
		{name: "Keenetic with unregistered mangle", release: keenetic, version: legacy, targets: present, tables: "filter\nnat\nnot_mangle\n", want: unverified, readsVersion: true},
		{name: "Keenetic with empty table inventory", release: keenetic, version: legacy, targets: present, want: unverified, readsVersion: true},
		{name: "Keenetic with missing table inventory", release: keenetic, version: legacy, targets: present, missingTables: true, want: unknown, readsVersion: true},
		{name: "Keenetic with nft and absent legacy target", release: keenetic, version: nft, targets: absent, want: unverified, readsVersion: true},
		{name: "OpenWrt nft with empty legacy proc", release: openwrt, version: nft, want: unverified},
		{name: "OpenWrt nft with missing legacy proc", release: openwrt, version: nft, missingTargets: true, want: unverified},
		{name: "OpenWrt legacy with absent targets", release: openwrt, version: legacy, targets: absent, want: unverified},
		{name: "synthetic nft namespace with populated legacy proc", release: "6.12.54-linuxkit", version: nft, targets: absent, want: unverified},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var readsVersion bool
			read := func(path string) ([]byte, error) {
				switch path {
				case kernelRelease:
					return []byte(tc.release), nil
				case ipv4Targets:
					if !tc.missingTargets {
						return []byte(tc.targets), nil
					}
				case ipv4Tables:
					if !tc.missingTables {
						return []byte(tc.tables), nil
					}
				case kernelModules:
					if !tc.missingModules {
						return []byte(tc.modules), nil
					}
				default:
					assert.Failf(t, "unexpected file read", "%s", path)
				}
				return nil, fs.ErrNotExist
			}
			stat := func(path string) (os.FileInfo, error) {
				assert.Equal(t, "/lib/modules/4.9-ndm-5/xt_TPROXY.ko", path, "unexpected firmware module path")
				if tc.moduleFile {
					return fs.Stat(fstest.MapFS{"xt_TPROXY.ko": {Mode: 0o644}}, "xt_TPROXY.ko")
				}
				return nil, fs.ErrNotExist
			}
			version := func(ctx context.Context, name string) ([]byte, error) {
				readsVersion = true
				_, ok := ctx.Deadline()
				assert.True(t, ok, "missing deadline for %q", name)
				assert.Equal(t, "fixture-iptables", name)
				return []byte(tc.version), tc.versionErr
			}
			got := probeTProxy(context.Background(), "fixture-iptables", read, stat, version)
			require.Equal(t, tc.want, got)
			require.Equal(t, tc.readsVersion, readsVersion)
		})
	}
}

func TestTProxyCanceledTableInventoryIsInconclusive(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	read := func(path string) ([]byte, error) {
		switch path {
		case kernelRelease:
			return []byte("4.9-ndm-5\n"), nil
		case ipv4Targets:
			return []byte("TPROXY\n"), nil
		case ipv4Tables:
			cancel()
			return []byte("mangle\n"), nil
		default:
			require.FailNowf(t, "unexpected read", "%s", path)
			return nil, fs.ErrNotExist
		}
	}
	version := func(context.Context, string) ([]byte, error) { return []byte("iptables v1.4.21\n"), nil }
	got := probeTProxy(ctx, "fixture-iptables", read, nil, version)
	require.Equal(t, TProxyReadiness{State: TProxyUnknown, Reason: TProxyProbeFailed}, got, "interrupted check")
}

func TestTProxyEmptyIPTablesPathFailsProbe(t *testing.T) {
	got := ProbeTProxyReadiness(t.Context(), "")
	want := TProxyReadiness{State: TProxyUnknown, Reason: TProxyProbeFailed}
	require.Equal(t, want, got, "ProbeTProxyReadiness(empty)")
}

func TestTProxyInventoryPreservesEvidenceAndOrder(t *testing.T) {
	const (
		release = "synthetic-release"
		// Path strings below are only keys in the injected callbacks.
		targets = "/proc/net/ip_tables_targets"
		tables  = "/proc/net/ip_tables_names"
		modules = "/proc/modules"
		module  = "/lib/modules/synthetic-release/xt_TPROXY.ko"
	)
	type step struct {
		path   string
		body   string
		err    error
		stat   bool
		mode   fs.FileMode
		cancel bool
	}
	present := step{path: targets, body: "REDIRECT\n TPROXY \n"}
	absent := step{path: targets, body: "REDIRECT\nOTHER_TPROXY\n"}
	mangle := step{path: tables, body: "nat\n mangle \n"}
	regular := step{path: module, stat: true, mode: 0o640}
	notLoaded := step{path: modules, body: "xt_TPROXY_other 100 0 - Live 0x0\n"}
	probeFailed := TProxyReadiness{State: "unknown", Reason: "probe_failed"}
	unregistered := TProxyReadiness{State: "unavailable", Reason: "target_not_registered"}
	unloaded := TProxyReadiness{State: "unavailable", Reason: "module_not_loaded"}

	for _, tt := range []struct {
		name        string
		steps       []step
		preCanceled bool
		want        TProxyReadiness
	}{
		{name: "whitespace targets", steps: []step{{path: targets, body: " \t\n"}}, want: probeFailed},
		{name: "unreadable targets", steps: []step{{path: targets, body: present.body, err: fs.ErrPermission}}, want: probeFailed},
		{name: "pre canceled still reads targets", steps: []step{present}, preCanceled: true, want: probeFailed},
		{name: "canceled while reading targets", steps: []step{{path: targets, body: absent.body, cancel: true}}, want: probeFailed},
		{name: "registered target and mangle", steps: []step{present, mangle}, want: TProxyReadiness{State: "ready"}},
		{name: "registered target and no mangle", steps: []step{present, {path: tables, body: "nat\nnot_mangle\n"}}, want: TProxyReadiness{State: "unknown"}},
		{name: "unreadable tables", steps: []step{present, {path: tables, body: mangle.body, err: fs.ErrPermission}}, want: probeFailed},
		{name: "canceled while reading mangle", steps: []step{present, {path: tables, body: mangle.body, cancel: true}}, want: probeFailed},
		{name: "no module file", steps: []step{absent, {path: module, stat: true, err: fs.ErrNotExist}}, want: unregistered},
		{name: "module path is a directory", steps: []step{absent, {path: module, stat: true, mode: fs.ModeDir | 0o750}}, want: unregistered},
		{name: "regular module file not loaded", steps: []step{absent, regular, notLoaded}, want: unloaded},
		{name: "regular module file listed", steps: []step{absent, regular, {path: modules, body: "xt_TPROXY 100 0 - Live 0x0\n"}}, want: unregistered},
		{name: "unreadable loaded modules", steps: []step{absent, regular, {path: modules, body: notLoaded.body, err: fs.ErrPermission}}, want: unregistered},
		{
			name:  "canceled stat still reads loaded modules",
			steps: []step{absent, {path: module, stat: true, mode: regular.mode, cancel: true}, notLoaded},
			want:  probeFailed,
		},
		{
			name:  "canceled while reading loaded modules",
			steps: []step{absent, regular, {path: modules, body: notLoaded.body, cancel: true}},
			want:  probeFailed,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tt.preCanceled {
				cancel()
			}
			next := 0
			call := func(path string, stat bool) step {
				t.Helper()
				require.Less(t, next, len(tt.steps), "unexpected probe %d: path=%q stat=%t; no remaining probes", next+1, path, stat)
				require.Equal(t, tt.steps[next].path, path, "unexpected probe %d path; remaining: %+v", next+1, tt.steps[next:])
				require.Equal(t, tt.steps[next].stat, stat, "unexpected probe %d stat; remaining: %+v", next+1, tt.steps[next:])
				s := tt.steps[next]
				next++
				if s.cancel {
					cancel()
				}
				return s
			}
			readFile := func(path string) ([]byte, error) {
				s := call(path, false)
				return []byte(s.body), s.err
			}
			stat := func(path string) (fs.FileInfo, error) {
				s := call(path, true)
				if s.err != nil {
					return nil, s.err
				}
				return fs.Stat(fstest.MapFS{"fixture": {Mode: s.mode}}, "fixture")
			}
			got := probeTProxyInventory(ctx, release, readFile, stat)
			assert.Equal(t, tt.want, got, "readiness")
			assert.Equal(t, len(tt.steps), next, "skipped expected probes: %+v", tt.steps[next:])
		})
	}
}
