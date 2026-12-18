package netfilter

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"testing"
)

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
		if got == nil {
			t.Fatal("no restore diagnostic")
		}
		if got.Err != err || got.Unwrap() != err || !errors.Is(got, err) {
			t.Error("restore diagnostic did not retain and unwrap the original error")
		} else if got.Error() != err.Error() {
			t.Errorf("restore error text = %q, want %q", got.Error(), err.Error())
		}
		want.Err, want.Wait = err, wait
		if *got != want {
			type diagnostic RestoreFailure
			t.Errorf("restore diagnostic = %+v, want %+v", diagnostic(*got), diagnostic(want))
		}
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
