package netfilter

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestCheckRetainsCommandFailure(t *testing.T) {
	for _, tc := range []struct {
		name, script, reason        string
		code                        int
		canceled, timedOut, missing bool
	}{
		{name: "missing rule", script: "echo 'rule unavailable' >&2; exit 1", reason: "check_failed", code: 1},
		{name: "command failure", script: "echo 'resource failure' >&2; exit 4", reason: "command_failed", code: 4},
		{name: "killed by signal", script: "kill -KILL $$", reason: "execution_failed", code: -1},
		{name: "executable absent", missing: true, reason: "execution_failed", code: -1},
		{name: "canceled", canceled: true, reason: "canceled", code: -1},
		{name: "deadline", timedOut: true, reason: "timeout", code: -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "iptables")
			if !tc.missing {
				require.NoError(t, os.WriteFile(path, []byte("#!/bin/sh\n"+tc.script+"\n"), 0700))
			}
			ctx := context.Background()
			if tc.canceled {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if tc.timedOut {
				var cancel context.CancelFunc
				ctx, cancel = context.WithDeadline(ctx, time.Now().Add(-time.Second))
				defer cancel()
			}
			f := &Firewall{Run: ExecRunner{}, IPTables: path}
			got := f.Check(ctx, testPlan(model.InterceptTProxy))
			require.NotNil(t, got, "failed command reported healthy")
			require.Equal(t, "nat", got.Table, "failure context = %+v", got)
			require.Equal(t, "PREROUTING", got.Chain, "failure context = %+v", got)
			require.Equal(t, "KEENPROXY_TCP", got.Target, "failure context = %+v", got)
			require.Equal(t, tc.code, got.ExitCode, "failure context = %+v", got)
			require.Equal(t, tc.reason, got.Reason, "failure context = %+v", got)
			require.NotEmpty(t, got.Error, "raw error lost: %+v", got)
			if tc.code == 1 {
				require.Contains(t, got.Error, "rule unavailable", "stderr lost: %+v", got)
			}
			require.False(t, f.Healthy(ctx, testPlan(model.InterceptTProxy)), "Healthy disagrees with detailed check")
		})
	}
}

func TestCheckInspectsEveryRequiredJump(t *testing.T) {
	for _, jump := range testPlan(model.InterceptTProxy).Jumps() {
		t.Run(jump.Table+"/"+jump.From+"/"+jump.To, func(t *testing.T) {
			r := &fakeRunner{missing: map[string]bool{jump.Table + "/" + jump.From + "/" + jump.To: true}}
			f := &Firewall{Run: r, IPTables: "iptables"}
			got := f.Check(context.Background(), testPlan(model.InterceptTProxy))
			require.NotNil(t, got, "failed jump not identified")
			require.Equal(t, jump.Table, got.Table, "failed jump not identified: %+v", got)
			require.Equal(t, jump.From, got.Chain, "failed jump not identified: %+v", got)
			require.Equal(t, jump.To, got.Target, "failed jump not identified: %+v", got)
		})
	}
	f := &Firewall{Run: &fakeRunner{}, IPTables: "iptables"}
	require.Nil(t, f.Check(context.Background(), testPlan(model.InterceptTProxy)))
	require.True(t, f.Healthy(context.Background(), testPlan(model.InterceptRedirect)), "healthy redirect plan rejected")
}

func TestFakeIPCheckRequiresExactPoolReject(t *testing.T) {
	r := &fakeRunner{missing: map[string]bool{"filter/" + ChainQUIC + "/REJECT": true}}
	f := &Firewall{Run: r, IPTables: "iptables"}
	p := testPlan(model.InterceptTProxy)
	p.FakeIP = true
	got := f.Check(t.Context(), p)
	require.NotNil(t, got, "intact jumps masked the missing pool rejection")
	require.Equal(t, "filter", got.Table, "intact jumps masked the missing pool rejection: %+v", got)
	require.Equal(t, ChainQUIC, got.Chain, "intact jumps masked the missing pool rejection: %+v", got)
	require.Equal(t, "REJECT", got.Target, "intact jumps masked the missing pool rejection: %+v", got)
	err := f.EnsureFakeIPPoolGuard(t.Context())
	require.Error(t, err, "unexpected check error was treated as proof the rule was absent: %v", r.calls)
	require.Len(t, r.calls, len(p.Jumps())+2, "unexpected check error was treated as proof the rule was absent: %v, %v", err, r.calls)
	clear(r.missing)
	require.Nil(t, f.Check(t.Context(), p), "verified plan reported unhealthy")
}
