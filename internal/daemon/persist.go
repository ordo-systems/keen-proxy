package daemon

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

func (d *Daemon) persistConfig(cfg *model.Config, recovery bool) error {
	raw, err := cfg.Marshal()
	if err != nil {
		return err
	}
	if previous, err := os.ReadFile(d.opt.ConfigPath); err == nil {
		if recovery {
			return persistRecoveryConfig(d.opt.ConfigPath, previous, raw)
		}
		if err := writeFile(d.opt.ConfigPath+".previous", previous, 0o600); err != nil {
			return fmt.Errorf("previous configuration was not saved: %w", err)
		}
	} else if recovery {
		return fmt.Errorf("previous configuration could not be read: %w", err)
	}
	if err := writeFile(d.opt.ConfigPath, raw, 0o600); err != nil {
		return fmt.Errorf("configuration was not saved: %w", err)
	}
	return nil
}

// persistRecoveryConfig stages the main YAML before publishing its backup.
// If the final rename fails, the original rollback snapshot can be restored
// without allocating disk space. Ordinary active applies keep their best-effort
// persistence behavior.
func persistRecoveryConfig(path string, original, next []byte) error {
	mainChanged := !bytes.Equal(original, next)
	var mainTemp string
	if mainChanged {
		var err error
		mainTemp, err = stageRecoveryFile(path, next)
		if err != nil {
			return fmt.Errorf("configuration was not saved: %w", err)
		}
		defer os.Remove(mainTemp)
	}

	previousPath := path + ".previous"
	previous, err := os.ReadFile(previousPath)
	missing := errors.Is(err, os.ErrNotExist)
	if err != nil && !missing {
		return fmt.Errorf("rollback snapshot could not be read: %w", err)
	}
	previousChanged := missing || !bytes.Equal(previous, original)
	var rollbackTemp string
	if previousChanged {
		if mainChanged && !missing {
			rollbackTemp, err = stageRecoveryFile(previousPath+".recovery", previous)
			if err != nil {
				return fmt.Errorf("rollback snapshot was not saved: %w", err)
			}
			defer func() {
				if rollbackTemp != "" {
					os.Remove(rollbackTemp)
				}
			}()
		}
		previousTemp, err := stageRecoveryFile(previousPath, original)
		if err != nil {
			return fmt.Errorf("previous configuration was not saved: %w", err)
		}
		defer os.Remove(previousTemp)
		if err := os.Rename(previousTemp, previousPath); err != nil {
			return fmt.Errorf("previous configuration was not saved: %w", err)
		}
	}

	if !mainChanged {
		return nil
	}
	if err := os.Rename(mainTemp, path); err != nil {
		saveErr := fmt.Errorf("configuration was not saved: %w", err)
		if previousChanged {
			if missing {
				if err := os.Remove(previousPath); err != nil && !errors.Is(err, os.ErrNotExist) {
					return errors.Join(saveErr, fmt.Errorf("rollback snapshot could not be removed: %w", err))
				}
			} else if err := os.Rename(rollbackTemp, previousPath); err != nil {
				preserved := rollbackTemp
				rollbackTemp = "" // Keep the distinct snapshot available for manual recovery.
				return errors.Join(saveErr, fmt.Errorf("could not restore rollback snapshot from %s: %w", preserved, err))
			}
		}
		return saveErr
	}
	return nil
}

func stageRecoveryFile(path string, data []byte) (string, error) {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return "", err
	}
	_, writeErr := f.Write(data)
	if err := errors.Join(writeErr, f.Close()); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// writeFile atomically replaces a file through a temporary file and rename.
// Identical contents are left untouched to avoid unnecessary watcher reloads.
func writeFile(path string, data []byte, perm os.FileMode) error {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) {
		return nil
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
