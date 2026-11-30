package daemon

import (
	"context"
	"errors"
	"reflect"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

// ErrPanelAccess reports an Apply that would change api settings for a caller
// without the panel token.
var ErrPanelAccess = errors.New("panel token required to change panel access settings")

type restrictedKey struct{}

// RestrictPanelAccess marks an operation from a caller without the panel token.
// The api settings choose the listener, the token file read at startup, and the
// token-exempt networks, so such a caller must not change them.
func RestrictPanelAccess(ctx context.Context) context.Context {
	return context.WithValue(ctx, restrictedKey{}, true)
}

// CheckPanelAccess refuses a restricted Apply whose api settings differ from
// the configuration it replaces. Call it under the lock that commits next so a
// concurrent change cannot slip between the check and the commit.
func CheckPanelAccess(ctx context.Context, current, next *model.Config) error {
	if ctx.Value(restrictedKey{}) == nil {
		return nil
	}
	if current != nil && reflect.DeepEqual(current.API, next.API) {
		return nil
	}
	return ErrPanelAccess
}
