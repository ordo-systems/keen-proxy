//go:build !linux

package fw4watch

import (
	"errors"
	"log/slog"
)

// Start reports that Linux firewall4 notifications are unavailable.
func Start(func(), *slog.Logger) (func(), error) {
	return nil, errors.New("firewall4 events require Linux")
}
