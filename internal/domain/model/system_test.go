package model

import (
	"encoding/json"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

// A valid memory recommendation must survive parse, save, clone, and the JSON API encoding.
func TestSystemMemoryLimitConfiguration(t *testing.T) {
	for _, tc := range []struct {
		mib   MemoryLimitMiB
		bytes int64
	}{{1, 1048576}, {400, 419430400}, {8796093022207, 9223372036853727232}} {
		value := tc.mib
		text := strconv.FormatInt(int64(value), 10)
		t.Run(text, func(t *testing.T) {
			cfg, err := Parse([]byte("system:\n  memory_limit_mib: " + text + "\n"))
			require.NoError(t, err, "valid memory limit rejected")
			require.NotNil(t, cfg.System.MemoryLimitMiB, "parsed limit")
			require.Equal(t, value, *cfg.System.MemoryLimitMiB, "parsed limit")
			raw, err := cfg.Marshal()
			require.NoError(t, err)
			require.Contains(t, string(raw), "memory_limit_mib: "+text, "memory recommendation lost during save")
			again, err := Parse(raw)
			require.NoError(t, err)
			require.NotNil(t, again.System.MemoryLimitMiB, "reload lost limit")
			require.Equal(t, value, *again.System.MemoryLimitMiB, "reload lost limit")
			cloned := cfg.Clone()
			*cfg.System.MemoryLimitMiB = 1
			require.NotNil(t, cloned.System.MemoryLimitMiB, "clone shares or lost the memory limit")
			require.Equal(t, value, *cloned.System.MemoryLimitMiB, "clone shares or lost the memory limit")
			got, ok := MemoryLimitBytes(again, 1)
			require.True(t, ok, "byte conversion")
			require.Equal(t, tc.bytes, got, "byte conversion")
		})
	}
	for _, value := range []string{"0", "-1", "8796093022208", "1.5", "400.5", "8796093022207.5"} {
		t.Run("reject_"+value, func(t *testing.T) {
			_, err := Parse([]byte("system:\n  memory_limit_mib: " + value + "\n"))
			require.Error(t, err, "invalid memory limit accepted")
		})
	}
	_, ok := MemoryLimitBytes(&Config{System: System{MemoryLimitMiB: new(MemoryLimitMiB(0))}}, 99)
	require.False(t, ok, "zero was convertible to a runtime limit")
}

// Existing configurations and an explicit null keep the process-start memory limit.
func TestSystemMemoryLimitOptional(t *testing.T) {
	for _, raw := range []string{"{}\n", "system:\n  memory_limit_mib: null\n", "system: {}\n"} {
		cfg, err := Parse([]byte(raw))
		require.NoError(t, err, "%q rejected", raw)
		require.Nil(t, cfg.System.MemoryLimitMiB, "%q became an override", raw)
		saved, err := cfg.Marshal()
		require.NoError(t, err)
		require.NotContains(t, string(saved), "memory_limit_mib", "absent limit was saved")
		got, ok := MemoryLimitBytes(cfg, 99)
		require.True(t, ok, "inherit")
		require.Equal(t, int64(99), got, "inherit")
	}
}

// The management API encodes this struct directly, so JSON must preserve and clear the field.
func TestSystemMemoryLimitJSON(t *testing.T) {
	var cfg Config
	require.NoError(t, json.Unmarshal([]byte(`{"system":{"memory_limit_mib":400}}`), &cfg))
	cfg.Defaults()
	require.NotNil(t, cfg.System.MemoryLimitMiB, "json limit")
	require.Equal(t, MemoryLimitMiB(400), *cfg.System.MemoryLimitMiB, "json limit")
	encoded, err := json.Marshal(cfg)
	require.NoError(t, err)
	require.Contains(t, string(encoded), `"memory_limit_mib":400`, "json lost the limit")
	require.NoError(t, json.Unmarshal([]byte(`{"system":{"memory_limit_mib":null}}`), &cfg))
	require.Nil(t, cfg.System.MemoryLimitMiB, "json null kept an override")
}

func TestSystemMemoryLimitKeepsStrictYAMLFields(t *testing.T) {
	_, err := Parse([]byte("system:\n  memory_limt_mib: 400\n"))
	require.Error(t, err, "misspelled system field accepted")
}
