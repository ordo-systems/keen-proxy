package support

import (
	"archive/zip"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
)

// BundleReadme is written to README.txt at the root of each diagnostic archive.
const BundleReadme = `KeenProxy diagnostic archive, format 1

config.json describes the applied configuration. It cannot be restored.
status.json summarizes runtime health at export time.
journals/ contains all readable retained routing, audit and system records
except panel-only diagnostics.

Aliases are consistent only within this archive. Credentials, raw profiles
and free-form log messages are excluded. Known event categories replace
message details. Event times, port numbers, policies and counts remain.
Review the archive before sharing, since these details can be identifying.
`

// Alias maps a sensitive identifier in a named namespace to a stable per-archive alias.
type Alias func(kind, value string) string

// NewArchiveAliases returns a per-archive HMAC aliaser using a fresh random key so
// exported aliases cannot be correlated across archives or checked against guesses.
func NewArchiveAliases() Alias {
	var key [32]byte
	rand.Read(key[:])
	return func(kind, value string) string {
		if value == "" || (kind == "connection" && (value == "direct" || value == "block")) {
			return value
		}
		if kind == "ip" || kind == "host" {
			if addr, err := netip.ParseAddr(value); err == nil {
				kind, value = "ip", addr.WithZone("").Unmap().String()
			} else if kind == "host" {
				value = strings.ToLower(strings.TrimSuffix(value, "."))
			}
		}
		mac := hmac.New(sha256.New, key[:])
		_, _ = io.WriteString(mac, kind+"\x00"+value)
		return kind + "-" + hex.EncodeToString(mac.Sum(nil)[:8])
	}
}

// BundleInput supplies runtime snapshots and journal accessors for diagnostic ZIP export.
type BundleInput struct {
	Config           *model.Config
	Status           daemon.Status
	Build            any
	InstalledRelease string
	GeneratedAt      time.Time
	Journals         func(journal.Kind) *journal.Journal
	Alias            Alias
}

// WriteBundle streams sanitized config, status, and retained journal records into a ZIP archive.
func WriteBundle(ctx context.Context, out io.Writer, in BundleInput) error {
	if in.Config == nil {
		return errors.New("configuration unavailable")
	}
	alias := in.Alias
	if alias == nil {
		alias = NewArchiveAliases()
	}
	now := in.GeneratedAt.UTC().Truncate(time.Second)
	if in.GeneratedAt.IsZero() {
		now = time.Now().UTC().Truncate(time.Second)
	}
	status := Status(in.Status, in.Build, alias)
	status["archive_format"] = 1
	status["generated_at"] = now
	status["installed_release"] = in.InstalledRelease

	z := zip.NewWriter(out)
	readme, err := z.Create("README.txt")
	if err != nil {
		return err
	}
	if _, err := io.WriteString(readme, BundleReadme); err != nil {
		return err
	}
	if err := writeBundleJSON(z, "config.json", Config(in.Config, alias)); err != nil {
		return err
	}
	if err := writeBundleJSON(z, "status.json", status); err != nil {
		return err
	}
	for _, kind := range journal.Kinds {
		var j *journal.Journal
		if in.Journals != nil {
			j = in.Journals(kind)
		}
		if err := writeSupportJournal(ctx, z, kind, j, alias); err != nil {
			return err
		}
	}
	return z.Close()
}

// Status copies operational measurements and aliases runtime connection IDs for status.json.
func Status(st daemon.Status, build any, alias Alias) map[string]any {
	if alias == nil {
		alias = NewArchiveAliases()
	}
	health := make(map[string]any, len(st.Health))
	for id, h := range st.Health {
		health[alias("connection", id)] = map[string]any{
			"ok": h.OK, "checked": h.Checked.UTC().Truncate(time.Second),
			"latency_ms": h.Latency, "error_class": FailureClass(h.Error),
		}
	}
	active := make(map[string]string, len(st.Failover))
	for id, f := range st.Failover {
		active[alias("connection", id)] = alias("connection", f.Active)
	}
	return map[string]any{
		"os": runtime.GOOS, "arch": runtime.GOARCH, "build": build,
		"started": st.Started.UTC().Truncate(time.Second), "mode": known(st.Mode, "redirect", "tproxy"),
		"firewall": st.Firewall, "firewall_restorations": st.Restored, "dns_listening": st.DNS != "",
		"online_devices": st.OnlineDevices, "intercept_sources": st.Sources,
		"country_databases": st.GeoIP.Active, "category_databases": st.GeoIP.Categories,
		"connection_health": health, "active_fallbacks": active,
	}
}

func journalClientHost(value string) string {
	if host, _, err := net.SplitHostPort(value); err == nil {
		return host
	}
	return strings.Trim(value, "[]")
}

func writeBundleJSON(z *zip.Writer, name string, value any) error {
	out, err := z.Create(name)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(value)
}

func writeSupportJournal(ctx context.Context, z *zip.Writer, kind journal.Kind, j *journal.Journal, alias Alias) error {
	out, err := z.Create("journals/" + string(kind) + ".jsonl")
	if err != nil || j == nil {
		return err
	}
	enc := json.NewEncoder(out)
	return j.Visit(func(entry journal.Entry) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return enc.Encode(Entry(kind, entry, alias))
	})
}
