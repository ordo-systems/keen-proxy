package api

import (
	"context"
	"io"
	"os/exec"
	"slices"
	"testing"
	"time"
)

func TestReadNDMAdmission(t *testing.T) {
	for _, tc := range []struct {
		name, command string
		cancelled     bool
		expired       bool
		dispatch      bool
	}{
		{name: "cancelled", command: "show interface", cancelled: true},
		{name: "expired", command: "show wireguard-server", expired: true},
		{name: "empty-command"},
		{name: "unknown-command", command: "show interface extra"},
		{name: "inventory", command: "show interface", dispatch: true},
		{name: "wireguard", command: "show wireguard-server", dispatch: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deadline := time.Now().Add(time.Minute)
			if tc.expired {
				deadline = time.Now().Add(-time.Minute)
			}
			ctx, cancel := context.WithDeadline(t.Context(), deadline)
			defer cancel()
			if tc.cancelled {
				cancel()
			}
			var commandCtx context.Context
			calls := 0
			got := readNDM(ctx, tc.command, func(child context.Context, program string, args ...string) *exec.Cmd {
				if !tc.dispatch {
					t.Fatalf("rejected request reached dispatch: %q %v", program, args)
				}
				calls++
				commandCtx = child
				if program != "/bin/ndmc" || !slices.Equal(args, []string{"-c", tc.command}) {
					t.Errorf("unexpected dispatch: %q %v", program, args)
				}
				if gotDeadline, ok := child.Deadline(); !ok || !gotDeadline.Equal(deadline) || child.Err() != nil {
					t.Errorf("dispatch lost the active request deadline: deadline=%v err=%v", gotDeadline, child.Err())
				}
				// Preassigned output makes StdoutPipe reject before creating a
				// descriptor. The fake has no executable and never starts.
				return &exec.Cmd{Stdout: io.Discard}
			})
			if got != nil {
				t.Errorf("unavailable output = %q, want nil", got)
			}
			if tc.dispatch {
				if calls != 1 {
					t.Fatalf("dispatch calls = %d, want 1", calls)
				}
				if commandCtx.Err() != context.Canceled || ctx.Err() != nil {
					t.Errorf("command scope must end without canceling the request: child=%v parent=%v", commandCtx.Err(), ctx.Err())
				}
			}
		})
	}
}
