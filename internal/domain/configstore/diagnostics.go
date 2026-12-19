package configstore

import (
	"errors"
	"io/fs"

	"golang.org/x/sys/unix"
	"gopkg.in/yaml.v3"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

// DiagnosticReason classifies a storage error for logs without including paths
// or values from rejected YAML. Callers supply the operation that failed.
func DiagnosticReason(err error) string {
	var pathErr *fs.PathError
	var yamlErr *yaml.TypeError
	switch {
	case errors.Is(err, ErrDurabilityUncertain):
		return "could not confirm the configuration write on disk"
	case errors.Is(err, model.ErrIncompletePanelTLS):
		return model.ErrIncompletePanelTLS.Error()
	case errors.Is(err, fs.ErrNotExist):
		return "configuration file or directory is missing"
	case errors.Is(err, fs.ErrPermission):
		return "permission denied"
	case errors.Is(err, fs.ErrExist):
		return "file or lock already exists"
	case errors.Is(err, unix.ENOSPC):
		return "not enough space on disk"
	case errors.Is(err, unix.EROFS):
		return "read-only filesystem"
	case errors.As(err, &pathErr):
		return "configuration file or directory could not be accessed"
	case errors.As(err, &yamlErr):
		return "invalid YAML fields or values"
	default:
		return "configuration data or storage check failed"
	}
}
