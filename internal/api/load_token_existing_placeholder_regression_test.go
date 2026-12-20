package api

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoadTokenRetainsExistingPlaceholder(t *testing.T) {
	const placeholder = "synthetic test placeholder"
	const fixture = " \t" + placeholder + "\r\n"
	path := filepath.Join(t.TempDir(), "placeholder.txt")
	require.NoError(t, os.WriteFile(path, []byte(fixture), 0600))

	got, created, err := LoadToken(path)
	assert.NoError(t, err)
	assert.False(t, created)
	assert.Equal(t, placeholder, got)

	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, fixture, string(raw), "loading the existing placeholder changed its file contents")
}
