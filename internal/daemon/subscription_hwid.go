package daemon

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"

	"github.com/ordo-systems/keen-proxy/internal/subscription"
)

// FetchSubscription shares the router's feed policy between preview and refresh.
func (d *Daemon) FetchSubscription(ctx context.Context, url string, sendHWID bool) ([]byte, *subscription.Userinfo, error) {
	var hwid string
	if sendHWID {
		var err error
		hwid, err = d.subscriptionHWID()
		if err != nil {
			return nil, nil, err
		}
	}
	return subscription.Fetch(ctx, url, hwid)
}

// subscriptionHWID keeps the identifier outside YAML exports and revision history.
// A malformed identity is not silently replaced: providers may count that as a new device.
func (d *Daemon) subscriptionHWID() (string, error) {
	if d.opt.ConfigPath == "" {
		return "", errors.New("subscription HWID requires a persistent configuration path")
	}
	d.subscriptionHWIDMu.Lock()
	defer d.subscriptionHWIDMu.Unlock()

	path := d.opt.ConfigPath + ".hwid"
	var id [16]byte
	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		if len(data) != hex.EncodedLen(len(id)) {
			return "", errors.New("stored subscription HWID is invalid")
		}
		if _, err := hex.Decode(id[:], data); err != nil {
			return "", errors.New("stored subscription HWID is invalid")
		}
		return string(data), nil
	case !errors.Is(err, os.ErrNotExist):
		return "", errors.New("could not read subscription HWID")
	}

	rand.Read(id[:])
	var encoded [32]byte
	hex.Encode(encoded[:], id[:])
	if err := writeFile(path, encoded[:], 0o600); err != nil {
		return "", errors.New("could not save subscription HWID")
	}
	return string(encoded[:]), nil
}
