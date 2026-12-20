package api

import (
	"runtime/debug"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLocalBuildIdentity(t *testing.T) {
	for _, modified := range []string{"true", "false"} {
		t.Run(modified, func(t *testing.T) {
			got := readRunningBuild(&debug.BuildInfo{Settings: []debug.BuildSetting{
				{Key: "vcs.revision", Value: "123456789abcdef"},
				{Key: "vcs.modified", Value: modified},
			}})
			require.Equal(t, "1234567", got.Revision, "unexpected local build metadata: %+v", got)
			require.Equal(t, modified == "true", got.Dirty, "unexpected local build metadata: %+v", got)
		})
	}
	got := readRunningBuild(nil)
	require.Empty(t, got.Revision, "expected no source metadata without VCS info: %+v", got)
	require.False(t, got.Dirty, "expected no source metadata without VCS info: %+v", got)
}
