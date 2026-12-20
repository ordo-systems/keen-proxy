//go:build linux

package engine

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLinuxPipeLogPathDoesNotRequireDevFD(t *testing.T) {
	p := PipeLogPath(6)
	require.Equal(t, "/proc/self/fd/6", p)
	require.False(t, strings.HasPrefix(p, "/dev/"), "pipe log path: %s", p)
}
