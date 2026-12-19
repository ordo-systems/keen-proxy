//go:build linux

package kmods

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestFirmwareModuleRejectsUnlistedInputs(t *testing.T) {
	for _, pair := range [][2]string{{"../4.9-ndm-5", "xt_comment"}, {"4.9-ndm-5", "../xt_comment"}, {"4.9-ndm-5", "xt_socket"}} {
		if file, err := openFirmwareModule(pair[0], pair[1]); !errors.Is(err, ErrModuleNotLoadable) {
			if file != nil {
				file.Close()
			}
			t.Fatalf("unexpected result for %v: %v", pair, err)
		}
	}
}

func TestFirmwareModuleOpensOnlyTrustedRegularFiles(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("fixture must be owned by root")
	}
	base := t.TempDir()
	const release, name = "4.9-ndm-5", "xt_comment"
	dir := filepath.Join(base, release)
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name+".ko")
	const contents = "inert module fixture"
	if err := os.WriteFile(path, []byte(contents), 0o644); err != nil {
		t.Fatal(err)
	}
	fd, err := openFirmwareDir(unix.AT_FDCWD, base)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	file, err := openModuleAt(fd, release, name)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(file)
	file.Close()
	if err != nil || string(got) != contents {
		t.Fatalf("opened wrong file: %q, %v", got, err)
	}
	if err := os.Chmod(path, 0o664); err != nil {
		t.Fatal(err)
	}
	if file, err := openModuleAt(fd, release, name); err == nil {
		file.Close()
		t.Fatal("opened group-writable module")
	}
	if err := os.Rename(path, path+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path+".real", 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path+".real", path); err != nil {
		t.Fatal(err)
	}
	if file, err := openModuleAt(fd, release, name); !errors.Is(err, unix.ELOOP) {
		if file != nil {
			file.Close()
		}
		t.Fatalf("expected rejection of symlinked module, got %v", err)
	}
}

func TestFirmwareFileRejections(t *testing.T) {
	t.Run("invalid descriptor", func(t *testing.T) {
		if err := checkFirmwareOwner(-1, unix.S_IFDIR); !errors.Is(err, unix.EBADF) {
			t.Fatalf("checkFirmwareOwner(-1) = %v, want EBADF", err)
		}
	})

	base, err := unix.Open(t.TempDir(), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(base)

	t.Run("missing release directory", func(t *testing.T) {
		const release, name = "4.9-ndm-5", "xt_comment"
		file, err := openModuleAt(base, release, name)
		if file != nil {
			file.Close()
		}
		if file != nil || !errors.Is(err, unix.ENOENT) {
			t.Fatalf("openModuleAt = (%v, %v), want (nil, ENOENT)", file, err)
		}
	})

	t.Run("untrusted directory owner", func(t *testing.T) {
		uid := os.Geteuid()
		if uid == 0 {
			t.Skip("fixture must be owned by a non-root user")
		}
		var st unix.Stat_t
		if err := unix.Fstat(base, &st); err != nil {
			t.Fatal(err)
		}
		mode := uint32(st.Mode)
		if st.Uid != uint32(uid) || mode&unix.S_IFMT != unix.S_IFDIR || mode&0o500 != 0o500 || mode&0o022 != 0 {
			t.Fatalf("fixture has uid %d and mode %#o, want uid %d and an owner-readable/searchable directory without group/world write", st.Uid, mode, uid)
		}

		if err := checkFirmwareOwner(base, unix.S_IFDIR); err == nil {
			t.Error("checkFirmwareOwner accepted a directory owned by a non-root user")
		}
		fd, err := openFirmwareDir(base, ".")
		if fd >= 0 {
			unix.Close(fd)
		}
		if fd != -1 || err == nil {
			t.Fatalf("openFirmwareDir = (%d, %v), want (-1, error)", fd, err)
		}
	})
}
