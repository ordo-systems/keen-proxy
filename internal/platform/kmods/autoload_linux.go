//go:build linux

package kmods

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// autoloadMarker pins the configured directory. Marker names are never
// supplied by callers, and the opt-in is represented by a trusted empty file.
type autoloadMarker struct {
	dir  int
	name string
}

func openAutoloadMarker(configPath, feature string) (autoloadMarker, error) {
	if FirmwareModuleName(feature) == "" || configPath == "" {
		return autoloadMarker{}, ErrModuleNotLoadable
	}
	path := configPath + ".autoload-" + feature
	dir, err := unix.Open(filepath.Dir(path), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return autoloadMarker{}, fmt.Errorf("open autoload marker directory: %w", err)
	}
	return autoloadMarker{dir: dir, name: filepath.Base(path)}, nil
}

func (m autoloadMarker) close() {
	_ = unix.Close(m.dir)
}

// remove clears even an unsafe opt-in, without following a symlink.
func (m autoloadMarker) remove() error {
	if err := unix.Unlinkat(m.dir, m.name, 0); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove autoload marker: %w", err)
	}
	return nil
}

// create enrolls the feature without replacing an existing marker.
func (m autoloadMarker) create() error {
	if err := m.checkDirectory(); err != nil {
		return err
	}
	fd, err := unix.Openat(m.dir, m.name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if errors.Is(err, os.ErrExist) {
		if present, inspectErr := m.enabled(); inspectErr != nil || present {
			return inspectErr
		}
	}
	if err != nil {
		return fmt.Errorf("create autoload marker: %w", err)
	}
	return unix.Close(fd)
}

func (m autoloadMarker) checkDirectory() error {
	var st unix.Stat_t
	if err := unix.Fstat(m.dir, &st); err != nil {
		return fmt.Errorf("inspect autoload marker directory: %w", err)
	}
	if !trustedAutoloadOwner(st) {
		return errors.New("unsafe autoload marker directory")
	}
	return nil
}

func (m autoloadMarker) enabled() (bool, error) {
	var st unix.Stat_t
	err := unix.Fstatat(m.dir, m.name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("inspect autoload marker: %w", err)
	}
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFREG || st.Size != 0 || st.Nlink != 1 || !trustedAutoloadOwner(st) {
		return false, errors.New("unsafe autoload marker")
	}
	if err := m.checkDirectory(); err != nil {
		return false, err
	}
	return true, nil
}

func trustedAutoloadOwner(st unix.Stat_t) bool {
	return (st.Uid == 0 || st.Uid == uint32(os.Geteuid())) && uint32(st.Mode)&0o022 == 0
}
