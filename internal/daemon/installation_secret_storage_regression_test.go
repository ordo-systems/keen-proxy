package daemon

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestInstallationSecretStorageRegression(t *testing.T) {
	const fixture = "0123456789abcdef0123456789abcdef"
	newDaemon := func(config string) *Daemon { return &Daemon{opt: Options{ConfigPath: config}} }
	wantFailure := func(t *testing.T, d *Daemon, message string) {
		t.Helper()
		if got, err := d.loadInstallationSecret(); got != "" || err == nil || err.Error() != message {
			t.Errorf("expected no value and error %q, got error %v", message, err)
		}
	}
	wantFixture := func(t *testing.T, d *Daemon) {
		t.Helper()
		if got, err := d.loadInstallationSecret(); err != nil || got != fixture {
			t.Fatalf("load did not return the synthetic fixture: %v", err)
		}
	}
	writeFixture := func(t *testing.T, path, contents string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	chmod := func(t *testing.T, path string, mode os.FileMode) {
		t.Helper()
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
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
		if contents, err := os.ReadFile(path); err != nil || string(contents) != "short" {
			t.Fatalf("rejected file changed: %v", err)
		}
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
		if err := unix.Lstat(path, &st); err != nil {
			t.Fatal("could not inspect the synthetic file")
		}
		fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal("could not open the private directory")
		}
		defer unix.Close(fd)

		got, err := readInstallationSecret(fd, name, st.Uid)
		if err != nil || string(got[:]) != fixture {
			t.Fatal("the actual owner should read the synthetic fixture")
		}
		got, err = readInstallationSecret(fd, name, st.Uid^1)
		if err == nil || err.Error() != "installation secret file must be owned by the daemon user" || got != ([32]byte{}) {
			t.Fatal("a different expected owner should be rejected without returning data")
		}
	})

	t.Run("missing and symlinked directories fail before file creation", func(t *testing.T) {
		dir := t.TempDir()
		missing := filepath.Join(dir, "missing")
		d := newDaemon(filepath.Join(missing, "synthetic.yml"))
		wantFailure(t, d, "could not open installation secret directory")
		if _, err := os.Lstat(missing); !os.IsNotExist(err) {
			t.Fatal("an attempt to load created the missing directory")
		}

		link := filepath.Join(dir, "link")
		target := t.TempDir()
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		wantFailure(t, newDaemon(filepath.Join(link, "synthetic.yml")), "could not open installation secret directory")
		if entries, err := os.ReadDir(target); err != nil || len(entries) != 0 {
			t.Fatalf("an attempt to load touched the symlink target: %v", err)
		}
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
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Fatalf("failed save left a file behind: %v", err)
		}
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
		if err := unix.Lstat(path, &st); err != nil {
			t.Fatal(err)
		}
		if st.Mode != unix.S_IFREG|0o600 || st.Uid != uint32(os.Geteuid()) {
			t.Fatal("expected a regular 0600 secret file owned by the daemon user")
		}
		persisted, err := os.ReadFile(path)
		if err != nil || len(persisted) != 32 {
			t.Fatalf("expected exactly 32 persisted bytes: %v", err)
		}
		for _, r := range values {
			if r.err != nil || r.value != string(persisted) {
				t.Errorf("concurrent load disagreed with the persisted value: %v", r.err)
			}
		}
		if got, err := newDaemon(config).loadInstallationSecret(); err != nil || got != string(persisted) {
			t.Errorf("fresh load disagreed with the persisted value: %v", err)
		}
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
			t.Errorf("expected no leftover temporary files: %v", err)
		}
	})
}
