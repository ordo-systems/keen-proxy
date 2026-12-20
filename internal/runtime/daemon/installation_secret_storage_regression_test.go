package daemon

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestInstallationSecretStorageRegression(t *testing.T) {
	const fixture = "0123456789abcdef0123456789abcdef"
	newDaemon := func(config string) *Daemon { return &Daemon{opt: Options{ConfigPath: config}} }
	wantFailure := func(t *testing.T, d *Daemon, message string) {
		t.Helper()
		got, err := d.loadInstallationSecret()
		assert.Empty(t, got, "expected no value")
		assert.EqualError(t, err, message)
	}
	wantFixture := func(t *testing.T, d *Daemon) {
		t.Helper()
		got, err := d.loadInstallationSecret()
		require.NoError(t, err, "load did not return the synthetic fixture")
		require.Equal(t, fixture, got, "load did not return the synthetic fixture")
	}
	writeFixture := func(t *testing.T, path, contents string) {
		t.Helper()
		require.NoError(t, os.WriteFile(path, []byte(contents), 0o600))
	}
	chmod := func(t *testing.T, path string, mode os.FileMode) {
		t.Helper()
		require.NoError(t, os.Chmod(path, mode))
	}

	t.Run("directory checks precede mode and size checks", func(t *testing.T) {
		dir := t.TempDir()
		config := filepath.Join(dir, "synthetic.yml")
		path := config + ".installation-secret"
		writeFixture(t, path, "short")
		chmod(t, path, 0o644)
		chmod(t, dir, 0o770)

		d := newDaemon(config)
		wantFailure(t, d, "installation secret directory is not private for writes")
		chmod(t, dir, 0o700)
		wantFailure(t, d, "installation secret file permissions must be 0600")
		chmod(t, path, 0o600)
		wantFailure(t, d, "installation secret file must contain exactly 32 bytes")
		contents, err := os.ReadFile(path)
		require.NoError(t, err, "rejected file changed")
		require.Equal(t, "short", string(contents), "rejected file changed")
		writeFixture(t, path, fixture)
		wantFixture(t, d)
	})

	t.Run("file owner must match the expected daemon user", func(t *testing.T) {
		dir := t.TempDir()
		const name = "synthetic-secret"
		path := filepath.Join(dir, name)
		writeFixture(t, path, fixture)
		chmod(t, path, 0o600)
		var st unix.Stat_t
		require.NoError(t, unix.Lstat(path, &st), "could not inspect the synthetic file")
		fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		require.NoError(t, err, "could not open the private directory")
		defer unix.Close(fd)

		got, err := readInstallationSecret(fd, name, st.Uid)
		require.NoError(t, err, "the actual owner should read the synthetic fixture")
		require.Equal(t, fixture, string(got[:]), "the actual owner should read the synthetic fixture")
		got, err = readInstallationSecret(fd, name, st.Uid^1)
		require.EqualError(t, err, "installation secret file must be owned by the daemon user", "a different expected owner should be rejected without returning data")
		require.Equal(t, [32]byte{}, got, "a different expected owner should be rejected without returning data")
	})

	t.Run("missing and symlinked directories fail before file creation", func(t *testing.T) {
		dir := t.TempDir()
		missing := filepath.Join(dir, "missing")
		d := newDaemon(filepath.Join(missing, "synthetic.yml"))
		wantFailure(t, d, "could not open installation secret directory")
		_, err := os.Lstat(missing)
		require.ErrorIs(t, err, os.ErrNotExist, "an attempt to load created the missing directory")

		link := filepath.Join(dir, "link")
		target := t.TempDir()
		require.NoError(t, os.Symlink(target, link))
		wantFailure(t, newDaemon(filepath.Join(link, "synthetic.yml")), "could not open installation secret directory")
		entries, err := os.ReadDir(target)
		require.NoError(t, err, "an attempt to load touched the symlink target")
		require.Empty(t, entries, "an attempt to load touched the symlink target")
	})

	t.Run("cached value stays stable but a configuration path is still required", func(t *testing.T) {
		config := filepath.Join(savedConfigDir(t), "synthetic.yml")
		path := config + ".installation-secret"
		d := newDaemon(config)
		writeFixture(t, path, fixture)
		wantFixture(t, d)
		wantFixture(t, newDaemon(config))
		writeFixture(t, path, "short")
		wantFixture(t, d)
		wantFailure(t, newDaemon(config), "installation secret file must contain exactly 32 bytes")

		d.opt.ConfigPath = ""
		wantFailure(t, d, "subscription HWID requires a persistent configuration path")
	})

	t.Run("save failure does not cache or leave a temporary file", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root can create a file in a directory without owner write permission")
		}
		dir := t.TempDir()
		config := filepath.Join(dir, "synthetic.yml")
		d := newDaemon(config)
		chmod(t, dir, 0o500)
		t.Cleanup(func() { chmod(t, dir, 0o700) })
		wantFailure(t, d, "could not save installation secret")
		entries, err := os.ReadDir(dir)
		require.NoError(t, err, "failed save left a file behind")
		require.Empty(t, entries, "failed save left a file behind")
		chmod(t, dir, 0o700)
		writeFixture(t, config+".installation-secret", fixture)
		wantFixture(t, d)
	})

	t.Run("concurrent first use publishes one private file for fresh and cached loads", func(t *testing.T) {
		dir := savedConfigDir(t)
		config := filepath.Join(dir, "synthetic.yml")
		first, second := newDaemon(config), newDaemon(config)
		start := make(chan struct{})
		type result struct {
			value string
			err   error
		}
		results := make(chan result, 4)
		for _, d := range []*Daemon{first, first, second, second} {
			go func() {
				<-start
				value, err := d.loadInstallationSecret()
				results <- result{value, err}
			}()
		}
		close(start)
		var values [4]result
		for i := range values {
			values[i] = <-results
		}

		path := config + ".installation-secret"
		var st unix.Stat_t
		require.NoError(t, unix.Lstat(path, &st))
		require.EqualValues(t, unix.S_IFREG|0o600, st.Mode, "expected a regular 0600 secret file owned by the daemon user")
		require.Equal(t, uint32(os.Geteuid()), st.Uid, "expected a regular 0600 secret file owned by the daemon user")
		persisted, err := os.ReadFile(path)
		require.NoError(t, err, "expected exactly 32 persisted bytes")
		require.Len(t, persisted, 32, "expected exactly 32 persisted bytes")
		for _, r := range values {
			assert.NoError(t, r.err, "concurrent load disagreed with the persisted value")
			assert.Equal(t, string(persisted), r.value, "concurrent load disagreed with the persisted value")
		}
		got, err := newDaemon(config).loadInstallationSecret()
		assert.NoError(t, err, "fresh load disagreed with the persisted value")
		assert.Equal(t, string(persisted), got, "fresh load disagreed with the persisted value")
		entries, err := os.ReadDir(dir)
		assert.NoError(t, err, "expected no leftover temporary files")
		assert.Len(t, entries, 1, "expected no leftover temporary files")
	})
}
