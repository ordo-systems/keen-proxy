package stats

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSampleProcessUsage(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(root, "self"), 0700))
	write := func(name, value string) {
		t.Helper()
		require.NoError(t, os.WriteFile(filepath.Join(root, name), []byte(value), 0600))
	}
	write("meminfo", "MemTotal: 262144 kB\nMemAvailable: 131072 kB\n")
	sample := func(router, guest, user, system, rss int) {
		t.Helper()
		write("stat", fmt.Sprintf("cpu %d 0 10 100 0 0 0 0 %d 0\n", router, guest))
		write("self/stat", fmt.Sprintf("7 (keen proxy ) test) S 0 0 0 0 0 0 0 0 0 0 %d %d 900 800 0 0 1 0 0 10000000 %d\n", user, system, rss))
	}
	var sampler systemSampler
	sample(100, 20, 15, 5, 20)
	sampler.sample(root)
	first := sampler.last.Process
	require.NotNil(t, first, "first sample")
	require.Nil(t, first.CPU, "first sample CPU")
	require.Equal(t, 20*uint64(os.Getpagesize()), first.RSSBytes)

	sample(200, 60, 19, 6, 25)
	sampler.sample(root)
	second := sampler.last.Process
	require.NotNil(t, second, "second sample")
	require.NotNil(t, second.CPU, "second sample CPU")
	require.Equal(t, float64(5), *second.CPU)
	require.Equal(t, 25*uint64(os.Getpagesize()), second.RSSBytes)

	require.Equal(t, float64(100), sampler.last.CPU)
	require.Equal(t, float64(50), sampler.last.MemPct)
	require.Equal(t, 256, sampler.last.MemMB)
	require.Equal(t, 20*uint64(os.Getpagesize()), first.RSSBytes, "earlier snapshot changed")

	write("stat", "cpu invalid\n")
	sampler.sample(root)
	got := sampler.last.Process
	require.NotNil(t, got, "RSS should remain available when router counters are missing")
	require.Nil(t, got.CPU, "CPU should be nil when router counters are missing")
	require.Equal(t, second.RSSBytes, got.RSSBytes, "RSS should remain available when router counters are missing")

	sample(250, 60, 20, 6, 25)
	sampler.sample(root)
	require.Nil(t, sampler.last.Process.CPU, "first valid sample after interruption must establish a new baseline")

	sample(350, 60, 20, 6, 25)
	sampler.sample(root)
	require.NotNil(t, sampler.last.Process.CPU, "idle process should report a measured zero")
	require.Equal(t, float64(0), *sampler.last.Process.CPU, "idle process should report a measured zero")

	sample(450, 60, 5, 1, 25)
	sampler.sample(root)
	require.Nil(t, sampler.last.Process.CPU, "a decreasing process counter cannot establish usage for the interval")

	sample(550, 60, 120, 2, 25)
	sampler.sample(root)
	require.NotNil(t, sampler.last.Process.CPU, "sampling skew must not produce usage greater than total router CPU time")
	require.Equal(t, float64(100), *sampler.last.Process.CPU, "sampling skew must not produce usage greater than total router CPU time")

	sampler.sample(root)
	require.Nil(t, sampler.last.Process.CPU, "unchanged router counters must not produce a percentage")

	write("self/stat", "truncated")
	sampler.sample(root)
	require.Nil(t, sampler.last.Process, "invalid process counters must not expose a stale measurement")

	sample(1, 0, 120, 2, 25)
	write("stat", "cpu 1 0 0 0\n")
	sampler.sample(root)
	sample(101, 0, 124, 3, 25)
	write("stat", "cpu 101 0 0 0\n")
	sampler.sample(root)
	require.NotNil(t, sampler.last.Process.CPU, "a nonzero baseline should work even after a reset")
	require.Equal(t, float64(5), *sampler.last.Process.CPU, "a nonzero baseline should work even after a reset")
}

func TestReadProcessRejectsInvalidStat(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stat")
	ticks, rss, ok := readProcess(path)
	require.False(t, ok, "a missing stat file returned a sample")
	require.Equal(t, uint64(0), ticks)
	require.Equal(t, uint64(0), rss)

	fields := strings.Fields("S 0 0 0 0 0 0 0 0 0 0 1 2 0 0 0 0 1 0 0 4096 1")
	for _, invalid := range []struct {
		name string
		stat string
	}{
		{"missing command delimiter", "42 invalid"},
		{"too few fields", "42 (short) S 0"},
		{"invalid user ticks", "42 (user) " + strings.Replace(strings.Join(fields, " "), "0 1 2", "0 x 2", 1)},
		{"invalid kernel ticks", "42 (kernel) " + strings.Replace(strings.Join(fields, " "), "0 1 2", "0 1 x", 1)},
		{"negative resident pages", "42 (rss) " + strings.Join(fields[:21], " ") + " -1"},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			require.NoError(t, os.WriteFile(path, []byte(invalid.stat), 0600))
			ticks, rss, ok := readProcess(path)
			require.False(t, ok, "invalid procfs data returned a sample")
			require.Equal(t, uint64(0), ticks)
			require.Equal(t, uint64(0), rss)
		})
	}
}
