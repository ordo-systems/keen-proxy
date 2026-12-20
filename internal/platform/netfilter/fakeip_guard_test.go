package netfilter

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

type fakeIPGuardStep struct {
	args string
	err  error
}

// fakeIPGuardRunner checks the exact command sequence without running iptables.
type fakeIPGuardRunner struct {
	t     *testing.T
	steps []fakeIPGuardStep
}

func (r *fakeIPGuardRunner) Run(_ context.Context, stdin, name string, args ...string) error {
	r.t.Helper()
	require.NotEmpty(r.t, r.steps, "unexpected command: %s %q (stdin: %q)", name, args, stdin)
	step := r.steps[0]
	r.steps = r.steps[1:]
	want := strings.Fields("-w -t filter " + step.args)
	require.Empty(r.t, stdin, "command = %s %q (stdin: %q), want synthetic-iptables %q with no stdin", name, args, stdin, want)
	require.Equal(r.t, "synthetic-iptables", name, "command = %s %q (stdin: %q), want synthetic-iptables %q with no stdin", name, args, stdin, want)
	require.Equal(r.t, want, args, "command = %s %q (stdin: %q), want synthetic-iptables %q with no stdin", name, args, stdin, want)
	return step.err
}

func TestEnsureFakeIPPoolGuard(t *testing.T) {
	const (
		checkReject  = "-C KEENPROXY_QUIC -d 198.18.0.0/15 -j REJECT"
		checkChain   = "-S KEENPROXY_QUIC"
		createChain  = "-N KEENPROXY_QUIC"
		insertReject = "-I KEENPROXY_QUIC 1 -d 198.18.0.0/15 -j REJECT"
		checkJump    = "-C FORWARD -j KEENPROXY_QUIC"
		insertJump   = "-I FORWARD 1 -j KEENPROXY_QUIC"
	)
	missingRule := fmt.Errorf("iptables: %w", &exec.ExitError{
		Stderr: []byte("iptables: Bad rule (does a matching rule exist in that chain?)."),
	})
	missingChain := fmt.Errorf("iptables: %w", &exec.ExitError{
		Stderr: []byte("iptables: Chain 'KEENPROXY_QUIC' does not exist"),
	})
	unexpected := fmt.Errorf("iptables: permission denied: %w", &exec.ExitError{
		Stderr: []byte("iptables: Permission denied (you must be root)"),
	})

	for _, tc := range []struct {
		name  string
		steps []fakeIPGuardStep
		op    string // Error context; empty for success or a typed jump-insertion error.
	}{
		{
			name:  "already guarded",
			steps: []fakeIPGuardStep{{checkReject, nil}, {checkJump, nil}},
		},
		{
			name: "repair rejection only",
			steps: []fakeIPGuardStep{{checkReject, missingRule}, {checkChain, nil}, {insertReject, nil},
				{checkJump, nil}, {checkReject, nil}, {checkJump, nil}},
		},
		{
			name: "repair jump only",
			steps: []fakeIPGuardStep{{checkReject, nil}, {checkJump, missingRule}, {insertJump, nil},
				{checkReject, nil}, {checkJump, nil}},
		},
		{
			name: "rebuild missing guard then verify",
			steps: []fakeIPGuardStep{{checkReject, missingChain}, {checkChain, missingChain}, {createChain, nil},
				{insertReject, nil}, {checkJump, missingRule}, {insertJump, nil}, {checkReject, nil}, {checkJump, nil}},
		},
		{
			name:  "stop on ambiguous rejection check",
			steps: []fakeIPGuardStep{{checkReject, unexpected}},
			op:    "check FakeIP pool rejection",
		},
		{
			name:  "stop on ambiguous chain check",
			steps: []fakeIPGuardStep{{checkReject, missingRule}, {checkChain, unexpected}},
			op:    "check FakeIP filter chain",
		},
		{
			name:  "stop when chain creation fails",
			steps: []fakeIPGuardStep{{checkReject, missingChain}, {checkChain, missingChain}, {createChain, unexpected}},
			op:    "create FakeIP filter chain",
		},
		{
			name:  "stop without deleting newly created chain when rejection insert fails",
			steps: []fakeIPGuardStep{{checkReject, missingChain}, {checkChain, missingChain}, {createChain, nil}, {insertReject, unexpected}},
			op:    "insert FakeIP pool rejection",
		},
		{
			name:  "stop on ambiguous jump check after rejection repair",
			steps: []fakeIPGuardStep{{checkReject, missingRule}, {checkChain, nil}, {insertReject, nil}, {checkJump, unexpected}},
			op:    "check FakeIP FORWARD jump",
		},
		{
			name:  "report typed jump insertion failure",
			steps: []fakeIPGuardStep{{checkReject, nil}, {checkJump, missingRule}, {insertJump, context.Canceled}},
		},
		{
			name: "stop without cleanup or retry when verified rejection is absent",
			steps: []fakeIPGuardStep{{checkReject, nil}, {checkJump, missingRule}, {insertJump, nil},
				{checkReject, missingRule}},
			op: "verify FakeIP pool rejection",
		},
		{
			name: "stop without cleanup or retry when verified jump is absent",
			steps: []fakeIPGuardStep{{checkReject, missingRule}, {checkChain, nil}, {insertReject, nil},
				{checkJump, nil}, {checkReject, nil}, {checkJump, missingRule}},
			op: "verify FakeIP FORWARD jump",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &fakeIPGuardRunner{t: t, steps: tc.steps}
			f := &Firewall{Run: r, IPTables: "synthetic-iptables", Restore: "synthetic-iptables-restore"}
			err := f.EnsureFakeIPPoolGuard(t.Context())
			require.Empty(t, r.steps, "missing commands; EnsureFakeIPPoolGuard returned %v", err)
			wantErr := tc.steps[len(tc.steps)-1].err
			if wantErr == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, wantErr)
			}
			if tc.op != "" {
				require.Error(t, err)
				require.True(t, strings.HasPrefix(err.Error(), tc.op+": "), "EnsureFakeIPPoolGuard error = %v, want operation %q", err, tc.op)
			}
			if errors.Is(wantErr, context.Canceled) {
				var failure *JumpInsertFailure
				wantJump := Jump{Table: "filter", From: "FORWARD", To: "KEENPROXY_QUIC"}
				require.ErrorAs(t, err, &failure)
				require.Equal(t, wantJump, failure.Jump)
				require.Equal(t, -1, failure.ExitCode)
				require.Equal(t, "canceled", failure.Reason)
			}
		})
	}
}
