package api

import (
	"context"
	"io"
	"os/exec"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
				require.True(t, tc.dispatch, "rejected request reached dispatch: %q %v", program, args)
				calls++
				commandCtx = child
				assert.Equal(t, "/bin/ndmc", program, "unexpected dispatch: %q %v", program, args)
				assert.Equal(t, []string{"-c", tc.command}, args, "unexpected dispatch: %q %v", program, args)
				gotDeadline, ok := child.Deadline()
				assert.True(t, ok, "dispatch lost the active request deadline: deadline=%v err=%v", gotDeadline, child.Err())
				assert.True(t, gotDeadline.Equal(deadline), "dispatch lost the active request deadline: deadline=%v err=%v", gotDeadline, child.Err())
				assert.NoError(t, child.Err(), "dispatch lost the active request deadline: deadline=%v", gotDeadline)
				// Preassigned output makes StdoutPipe reject before creating a
				// descriptor. The fake has no executable and never starts.
				return &exec.Cmd{Stdout: io.Discard}
			})
			assert.Nil(t, got, "unavailable output = %q", got)
			if tc.dispatch {
				require.Equal(t, 1, calls, "dispatch calls")
				assert.ErrorIs(t, commandCtx.Err(), context.Canceled, "command scope must end without canceling the request")
				assert.NoError(t, ctx.Err(), "command scope must end without canceling the request")
			}
		})
	}
}
