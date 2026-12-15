package netfilter

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"testing"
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
	if len(r.steps) == 0 {
		r.t.Fatalf("unexpected command: %s %q (stdin: %q)", name, args, stdin)
	}
	step := r.steps[0]
	r.steps = r.steps[1:]
	want := strings.Fields("-w -t filter " + step.args)
	if stdin != "" || name != "synthetic-iptables" || !slices.Equal(args, want) {
		r.t.Fatalf("command = %s %q (stdin: %q), want synthetic-iptables %q with no stdin", name, args, stdin, want)
	}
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
			if len(r.steps) != 0 {
				t.Fatalf("missing commands starting at %q; EnsureFakeIPPoolGuard returned %v", r.steps[0].args, err)
			}
			wantErr := tc.steps[len(tc.steps)-1].err
			if !errors.Is(err, wantErr) {
				t.Fatalf("EnsureFakeIPPoolGuard error = %v, want cause %v", err, wantErr)
			}
			if tc.op != "" && !strings.HasPrefix(err.Error(), tc.op+": ") {
				t.Fatalf("EnsureFakeIPPoolGuard error = %v, want operation %q", err, tc.op)
			}
			if wantErr == context.Canceled {
				var failure *JumpInsertFailure
				wantJump := Jump{Table: "filter", From: "FORWARD", To: "KEENPROXY_QUIC"}
				if !errors.As(err, &failure) || failure.Jump != wantJump || failure.ExitCode != -1 || failure.Reason != "canceled" {
					t.Fatalf("EnsureFakeIPPoolGuard error = %#v, want canceled insert failure for %+v", err, wantJump)
				}
			}
		})
	}
}
