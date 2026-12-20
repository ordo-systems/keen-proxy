//go:build !linux

package kmods

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// autoloadMarker represents the opt-in marker path on non-Linux development
// and test hosts without importing Linux-only syscall packages.
type autoloadMarker struct {
	dir  string
	path string
}

func openAutoloadMarker(configPath, feature string) (autoloadMarker, error) {
	if FirmwareModuleName(feature) == "" || configPath == "" {
		return autoloadMarker{}, ErrModuleNotLoadable
	}
	path := configPath + ".autoload-" + feature
	dir := filepath.Dir(path)
	info, err := os.Lstat(dir)
	if err != nil {
		return autoloadMarker{}, fmt.Errorf("open autoload marker directory: %w", err)
	}
	if !info.IsDir() {
		return autoloadMarker{}, fmt.Errorf("open autoload marker directory: %w", errors.New("not a directory"))
	}
	return autoloadMarker{dir: dir, path: path}, nil
}

func (autoloadMarker) close() {}

// remove clears even an unsafe opt-in without following a symlink or removing directories.
func (m autoloadMarker) remove() error {
	info, err := os.Lstat(m.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("remove autoload marker: %w", err)
	}
	if info.IsDir() {
		return fmt.Errorf("remove autoload marker: %w", errors.New("is a directory"))
	}
	if err := os.Remove(m.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove autoload marker: %w", err)
	}
	return nil
}

// create enrolls the feature without replacing an existing marker.
func (m autoloadMarker) create() error {
	if err := m.checkDirectory(); err != nil {
		return err
	}
	f, err := os.OpenFile(m.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		if present, inspectErr := m.enabled(); inspectErr != nil || present {
			return inspectErr
		}
	}
	if err != nil {
		return fmt.Errorf("create autoload marker: %w", err)
	}
	return f.Close()
}

func (m autoloadMarker) checkDirectory() error {
	info, err := os.Lstat(m.dir)
	if err != nil {
		return fmt.Errorf("inspect autoload marker directory: %w", err)
	}
	if !info.IsDir() || !trustedAutoloadFileInfo(info) {
		return errors.New("unsafe autoload marker directory")
	}
	return nil
}

func (m autoloadMarker) enabled() (bool, error) {
	info, err := os.Lstat(m.path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("inspect autoload marker: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() != 0 || autoloadLinkCount(info) != 1 || !trustedAutoloadFileInfo(info) {
		return false, errors.New("unsafe autoload marker")
	}
	if err := m.checkDirectory(); err != nil {
		return false, err
	}
	return true, nil
}
