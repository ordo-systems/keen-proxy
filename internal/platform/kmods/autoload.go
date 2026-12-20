package kmods

import (
	"context"
	"errors"
	"os"
)

// DecorateAutoload merges the saved boot opt-in marker state into status.
func DecorateAutoload(configPath, feature string, status *KernelModuleStatus) {
	marker, err := openAutoloadMarker(configPath, feature)
	if err != nil {
		status.CanAutoload = false
		return
	}
	defer marker.close()
	status.Autoload, err = marker.enabled()
	if status.CanAutoload {
		status.CanAutoload = err == nil && (status.Autoload || marker.checkDirectory() == nil)
	}
}

// SetAutoload creates or removes the saved boot opt-in marker for feature.
func SetAutoload(configPath, feature string, enabled bool) error {
	marker, err := openAutoloadMarker(configPath, feature)
	if err != nil {
		if !enabled && errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer marker.close()
	if !enabled {
		return marker.remove()
	}
	return marker.create()
}

// LoadSaved invokes load only when feature has a valid saved autoload marker.
func LoadSaved(ctx context.Context, configPath, feature string, load func(context.Context, string) (bool, error)) (enrolled, verified bool, err error) {
	marker, err := openAutoloadMarker(configPath, feature)
	if errors.Is(err, os.ErrNotExist) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	enabled, err := marker.enabled()
	marker.close()
	if err != nil || !enabled {
		return false, false, err
	}
	verified, err = load(ctx, feature)
	return true, verified, err
}
