package daemon

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription"
	"golang.org/x/sys/unix"
)

const installationSecretSize = 32

// FetchSubscription downloads with the caller's destination policy, User-Agent
// override, and, when opted in, the installation's provider-specific identity.
func (d *Daemon) FetchSubscription(ctx context.Context, url string, sendHWID bool, userAgent string, policy subscription.DestinationPolicy) ([]byte, *subscription.Userinfo, error) {
	var secret string
	if sendHWID {
		var err error
		secret, err = d.loadInstallationSecret()
		if err != nil {
			return nil, nil, err
		}
	}
	d.mu.Lock()
	var lan []string
	if d.cfg != nil {
		lan = d.cfg.LAN.IngressInterfaces()
	}
	d.mu.Unlock()
	body, userinfo, err := subscription.FetchWithLAN(ctx, url, secret, userAgent, policy, lan)
	if err != nil {
		d.logFeedDestinationDenied("subscription_preview", err)
	}
	return body, userinfo, err
}

// loadInstallationSecret only publishes a secret once it is durable. A malformed
// or inaccessible file is not replaced: that would change all provider identities.
func (d *Daemon) loadInstallationSecret() (string, error) {
	if d.opt.ConfigPath == "" {
		return "", errors.New("subscription HWID requires a persistent configuration path")
	}
	return d.subscriptions.getOrLoadInstallationSecret(func() (string, error) {
		path := d.opt.ConfigPath + ".installation-secret"
		dir, err := unix.Open(filepath.Dir(path), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if err != nil {
			return "", errors.New("could not open installation secret directory")
		}
		defer unix.Close(dir)
		var st unix.Stat_t
		uid := uint32(os.Geteuid())
		if err := unix.Fstat(dir, &st); err != nil {
			return "", errors.New("could not inspect installation secret directory")
		}
		if st.Mode&0o022 != 0 || (st.Uid != 0 && st.Uid != uid) {
			return "", errors.New("installation secret directory is not private for writes")
		}

		name := filepath.Base(path)
		secret, err := readInstallationSecret(dir, name, uid)
		if errors.Is(err, os.ErrNotExist) {
			rand.Read(secret[:])
			if err = saveInstallationSecret(dir, name, &secret); errors.Is(err, os.ErrExist) {
				// Another process won the first-use race. Use its secret, not ours.
				secret, err = readInstallationSecret(dir, name, uid)
			} else if err != nil {
				return "", errors.New("could not save installation secret")
			}
		}
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return "", errors.New("installation secret file disappeared during initialization")
			}
			return "", err
		}
		// Also required when the file is visible but a previous creator did not
		// finish syncing the directory before it exited.
		if err := unix.Fsync(dir); err != nil {
			return "", errors.New("could not sync installation secret directory")
		}
		return string(secret[:]), nil
	})
}

func readInstallationSecret(dir int, name string, uid uint32) ([installationSecretSize]byte, error) {
	var secret [installationSecretSize]byte
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return secret, errors.New("installation secret file must not be a symbolic link")
		}
		if !errors.Is(err, os.ErrNotExist) {
			return secret, errors.New("could not open installation secret file")
		}
		return secret, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return secret, errors.New("could not inspect installation secret file")
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return secret, errors.New("installation secret file must be a regular file")
	}
	if st.Uid != uid {
		return secret, errors.New("installation secret file must be owned by the daemon user")
	}
	if st.Mode != unix.S_IFREG|0o600 {
		return secret, errors.New("installation secret file permissions must be 0600")
	}
	if st.Size != installationSecretSize {
		return secret, errors.New("installation secret file must contain exactly 32 bytes")
	}
	if _, err := io.ReadFull(f, secret[:]); err != nil {
		return secret, errors.New("could not read installation secret file")
	}
	return secret, nil
}

// saveInstallationSecret installs a synced file without replacing an existing one.
func saveInstallationSecret(dir int, name string, secret *[installationSecretSize]byte) error {
	tmp := ".installation-secret-" + rand.Text()
	fd, err := unix.Openat(dir, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Unlinkat(dir, tmp, 0) }()
	f := os.NewFile(uintptr(fd), tmp)
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	_, err = f.Write(secret[:])
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	return unix.Linkat(dir, tmp, dir, name, 0)
}
