package netfilter

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestApplyReportsLegacyRestoreFailureLocation(t *testing.T) {
	for _, tc := range []struct {
		name, pattern, stderr, operation, chain, target string
	}{
		{"rule", `/-j TPROXY/`, `"iptables-restore: line " NR " failed"`, "append_rule", ChainUDP, "TPROXY"},
		{"commit", `/^COMMIT$/ && table == "*mangle"`, `"iptables-restore: line " NR " failed"`, "commit", "", ""},
		{"legacy parameter error", `/-j TPROXY/`, `"Error occurred at line: " NR`, "append_rule", ChainUDP, "TPROXY"},
		{"nft rule error", `/-j TPROXY/`, `"iptables-restore: line " NR ": RULE_APPEND failed (Invalid argument): rule in chain KEENPROXY_UDP"`, "append_rule", ChainUDP, "TPROXY"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			restore := filepath.Join(t.TempDir(), "iptables-restore")
			script := `#!/bin/sh
case "$*" in
  '-w --noflush --test') cat >/dev/null ;;
  '-w --noflush') printf "%s: invalid option -- 'w'\n" "$0" >&2; exit 1 ;;
  '--noflush') awk '/^\*/ { table = $0 } ` + tc.pattern + ` { print ` + tc.stderr + `; exit }' >&2; exit 1 ;;
  *) exit 99 ;;
esac
`
			require.NoError(t, os.WriteFile(restore, []byte(script), 0700))
			f := &Firewall{Run: ExecRunner{}, Restore: restore}
			err := f.Apply(t.Context(), testPlan(model.InterceptTProxy))
			var failure *RestoreFailure
			require.ErrorAs(t, err, &failure)
			require.False(t, failure.Wait)
			require.Equal(t, 1, failure.ExitCode)
			require.Positive(t, failure.Line)
			require.Equal(t, "mangle", failure.Table)
			require.Equal(t, tc.operation, failure.Operation)
			require.Equal(t, tc.chain, failure.Chain)
			require.Equal(t, tc.target, failure.Target)
		})
	}
}

func TestDescribeRestoreFailureEntry(t *testing.T) {
	const rules = `*filter
:INPUT_FIXTURE - [0:0]
-A INPUT_FIXTURE -p tcp -j ACCEPT -j REJECT
COMMIT
# outside a table
*mangle

:ROUTE_FIXTURE - [0:0]
-A ROUTE_FIXTURE
-A ROUTE_FIXTURE -j TPROXY --on-port 10000
-A
 COMMIT
# still in mangle
COMMIT
# outside again
`
	check := func(t *testing.T, err error, wait bool, want RestoreFailure) {
		t.Helper()
		got := describeRestoreFailure(err, rules, wait)
		require.NotNil(t, got, "no restore diagnostic")
		if assert.Same(t, err, got.Err, "restore diagnostic did not retain the original error") &&
			assert.Same(t, err, got.Unwrap(), "restore diagnostic did not unwrap the original error") &&
			assert.ErrorIs(t, got, err, "restore diagnostic did not match the original error") {
			assert.EqualError(t, got, err.Error())
		}
		want.Err, want.Wait = err, wait
		assert.Equal(t, want, *got, "restore diagnostic")
	}

	t.Run("ordinary failure", func(t *testing.T) {
		check(t, errors.New("line 3 failed"), true, RestoreFailure{ExitCode: -1})
	})
	for _, tc := range []struct {
		name, stderr string
		want         RestoreFailure
	}{
		{"first recognized report", "unrelated noise\r\nlegacy: line 3 failed\r\nError occurred at line: 8",
			RestoreFailure{ExitCode: -1, Line: 3, Table: "filter", Operation: "append_rule", Chain: "INPUT_FIXTURE", Target: "ACCEPT"}},
		{"parameter diagnostic", "Error occurred at line: 8",
			RestoreFailure{ExitCode: -1, Line: 8, Table: "mangle", Operation: "declare_chain", Chain: "ROUTE_FIXTURE"}},
		{"nft diagnostic", "restore: line 10: RULE_APPEND failed (Invalid argument): extra detail",
			RestoreFailure{ExitCode: -1, Line: 10, Table: "mangle", Operation: "append_rule", Chain: "ROUTE_FIXTURE", Target: "TPROXY"}},
		{"first line is one-based", "line 1 failed",
			RestoreFailure{ExitCode: -1, Line: 1, Table: "filter", Operation: "table"}},
		{"new table header", "line 6 failed",
			RestoreFailure{ExitCode: -1, Line: 6, Table: "mangle", Operation: "table"}},
		{"commit still belongs to table", "line 4 failed",
			RestoreFailure{ExitCode: -1, Line: 4, Table: "filter", Operation: "commit"}},
		{"table cleared after commit", "line 5 failed",
			RestoreFailure{ExitCode: -1, Line: 5}},
		{"blank line inside table", "line 7 failed",
			RestoreFailure{ExitCode: -1, Line: 7}},
		{"rule without jump", "line 9 failed",
			RestoreFailure{ExitCode: -1, Line: 9, Table: "mangle", Operation: "append_rule", Chain: "ROUTE_FIXTURE"}},
		{"append without chain", "line 11 failed",
			RestoreFailure{ExitCode: -1, Line: 11, Table: "mangle"}},
		{"indented commit is not a boundary", "line 13 failed",
			RestoreFailure{ExitCode: -1, Line: 13, Table: "mangle"}},
		{"unknown operation retains table", "line 12 failed",
			RestoreFailure{ExitCode: -1, Line: 12, Table: "mangle"}},
		{"trailing empty line", "line 16 failed",
			RestoreFailure{ExitCode: -1, Line: 16}},
		{"outside input", "line 99 failed",
			RestoreFailure{ExitCode: -1, Line: 99}},
		{"zero does not fall through", "line 0 failed\nline 3 failed",
			RestoreFailure{ExitCode: -1}},
		{"overflow does not fall through", "line 99999999999999999999999999 failed\nline 3 failed",
			RestoreFailure{ExitCode: -1}},
		{"malformed line report", "line -3 failed\nline 3 failed unexpectedly",
			RestoreFailure{ExitCode: -1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exit := &exec.ExitError{Stderr: []byte(tc.stderr)}
			err := fmt.Errorf("restore invocation: %w", exit)
			check(t, err, false, tc.want)
		})
	}
	t.Run("status without a line", func(t *testing.T) {
		// A zero process state gives a synthetic status without starting a process.
		exit := &exec.ExitError{ProcessState: new(os.ProcessState), Stderr: []byte("no location")}
		check(t, exit, true, RestoreFailure{ExitCode: 0})
	})
}
