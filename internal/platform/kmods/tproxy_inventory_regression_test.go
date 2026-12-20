package kmods

import (
	"context"
	"io/fs"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
