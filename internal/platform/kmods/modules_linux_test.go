//go:build linux

package kmods

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestFirmwareModuleRejectsUnlistedInputs(t *testing.T) {
	for _, pair := range [][2]string{{"../4.9-ndm-5", "xt_comment"}, {"4.9-ndm-5", "../xt_comment"}, {"4.9-ndm-5", "xt_socket"}} {
		file, err := openFirmwareModule(pair[0], pair[1])
		if file != nil {
			file.Close()
		}
		require.ErrorIs(t, err, ErrModuleNotLoadable, "unexpected result for %v", pair)
	}
}

func TestFirmwareModuleOpensOnlyTrustedRegularFiles(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("fixture must be owned by root")
	}
	base := t.TempDir()
	const release, name = "4.9-ndm-5", "xt_comment"
	dir := filepath.Join(base, release)
	require.NoError(t, os.Mkdir(dir, 0o755))
	path := filepath.Join(dir, name+".ko")
	const contents = "inert module fixture"
	require.NoError(t, os.WriteFile(path, []byte(contents), 0o644))
	fd, err := openFirmwareDir(unix.AT_FDCWD, base)
	require.NoError(t, err)
	defer unix.Close(fd)
	file, err := openModuleAt(fd, release, name)
	require.NoError(t, err)
	got, err := io.ReadAll(file)
	file.Close()
	require.NoError(t, err)
	require.Equal(t, contents, string(got), "opened wrong file")
	require.NoError(t, os.Chmod(path, 0o664))
	file, err = openModuleAt(fd, release, name)
	if file != nil {
		file.Close()
	}
	require.Error(t, err, "opened group-writable module")
	require.NoError(t, os.Rename(path, path+".real"))
	require.NoError(t, os.Chmod(path+".real", 0o644))
	require.NoError(t, os.Symlink(path+".real", path))
	file, err = openModuleAt(fd, release, name)
	if file != nil {
		file.Close()
	}
	require.ErrorIs(t, err, unix.ELOOP, "expected rejection of symlinked module")
}

func TestFirmwareFileRejections(t *testing.T) {
	t.Run("invalid descriptor", func(t *testing.T) {
		require.ErrorIs(t, checkFirmwareOwner(-1, unix.S_IFDIR), unix.EBADF)
	})

	base, err := unix.Open(t.TempDir(), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	require.NoError(t, err)
	defer unix.Close(base)

	t.Run("missing release directory", func(t *testing.T) {
		const release, name = "4.9-ndm-5", "xt_comment"
		file, err := openModuleAt(base, release, name)
		if file != nil {
			file.Close()
		}
		require.Nil(t, file)
		require.ErrorIs(t, err, unix.ENOENT)
	})

	t.Run("untrusted directory owner", func(t *testing.T) {
		uid := os.Geteuid()
		if uid == 0 {
			t.Skip("fixture must be owned by a non-root user")
		}
		var st unix.Stat_t
		require.NoError(t, unix.Fstat(base, &st))
		mode := uint32(st.Mode)
		require.Equal(t, uint32(uid), st.Uid, "fixture has uid %d and mode %#o", st.Uid, mode)
		require.Equal(t, uint32(unix.S_IFDIR), mode&unix.S_IFMT, "fixture mode %#o", mode)
		require.Equal(t, uint32(0o500), mode&0o500, "fixture mode %#o", mode)
		require.Zero(t, mode&0o022, "fixture mode %#o", mode)

		assert.Error(t, checkFirmwareOwner(base, unix.S_IFDIR), "checkFirmwareOwner accepted a directory owned by a non-root user")
		fd, err := openFirmwareDir(base, ".")
		if fd >= 0 {
			unix.Close(fd)
		}
		require.Equal(t, -1, fd)
		require.Error(t, err)
	})
}
