package update

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestWorkerEnvOrdinaryInputs(t *testing.T) {
	base := []string{
		"LANG=C",
		"KEENPROXY_PLATFORM=entware",
		"PATH=/fixture/bin",
		"KEENPROXY_PREFIX=/fixture/previous",
	}
	for _, tc := range []struct {
		name, platform, prefix string
		want                   []string
	}{
		{
			name: "replace", platform: "openwrt", prefix: "/fixture/native",
			want: []string{"LANG=C", "PATH=/fixture/bin", "KEENPROXY_PLATFORM=openwrt", "KEENPROXY_PREFIX=/fixture/native"},
		},
		{
			name: "omit_platform", prefix: "/fixture/managed",
			want: []string{"LANG=C", "PATH=/fixture/bin", "KEENPROXY_PREFIX=/fixture/managed"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, workerEnv(base, tc.platform, tc.prefix), "workerEnv")
		})
	}
}
