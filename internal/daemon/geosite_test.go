package daemon

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/configstore"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/resourceexchange"
	"google.golang.org/protobuf/encoding/protowire"
)

func TestGeoSitePreviewReportsUnavailableStorage(t *testing.T) {
	blocked := filepath.Join(t.TempDir(), "blocked")
	if err := os.WriteFile(blocked, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	d := &Daemon{cfg: quietConfig(t), nativeSRSDir: filepath.Join(blocked, "native")}
	_, err := d.PreviewGeoSite(t.Context(), "https://127.0.0.1/geosite.dat")
	if err == nil || !strings.Contains(err.Error(), "GeoSite download storage") {
		t.Fatalf("preview should report unavailable storage: %v", err)
	}
}

func TestGeoSiteApplyRefreshAndUnavailableCategory(t *testing.T) {
	ctx := t.Context()
	cfg := quietConfig(t)
	cfg.System.MemoryLimitMiB = new(model.MemoryLimitMiB(256))
	path := writeSavedConfig(t, cfg)
	d := newMemoryDaemon(t, path, &gateRunner{})
	stop := sync.OnceFunc(d.shutdown)
	t.Cleanup(stop)
	t.Cleanup(d.closeGeoSite)
	if err := d.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	const url = "https://127.0.0.1/geosite.dat"
	installTestGeoSite(t, d, url, "github", "old.example")
	tags, err := d.PreviewGeoSite(ctx, url)
	if err != nil || !slices.Equal(tags, []string{"github"}) {
		t.Fatalf("preview = %v, %v", tags, err)
	}
	digest, err := d.StageGeoSite(ctx, url, tags)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Config().Groups) != 0 {
		t.Fatal("staging changed the active groups")
	}

	draft := d.Config()
	draft.NativeRuleSets = []model.NativeRuleSet{{ID: "geosite", Name: "GeoSite", Digest: digest, URL: url, GeoSiteTags: "github"}}
	draft.Groups = []model.Group{{Name: "Domain routes", Target: model.TargetDirect, NativeRuleSets: []string{"geosite"}}}
	if err := d.Apply(ctx, draft); err != nil {
		t.Fatal(err)
	}

	installTestGeoSite(t, d, url, "github", "new.example")
	if err := d.refreshNativeSRS(ctx, "geosite", false); err != nil {
		t.Fatal(err)
	}
	latest := d.NativeSRSStatuses()[0].ActiveDigest
	if latest == "" || latest == digest {
		t.Fatalf("refresh did not activate a new revision: %s", latest)
	}

	installTestGeoSite(t, d, url, "openai", "other.example")
	if err := d.refreshNativeSRS(ctx, "geosite", false); err == nil {
		t.Fatal("refresh accepted a missing tag")
	}
	if status := d.NativeSRSStatuses()[0]; status.ActiveDigest != latest || !strings.Contains(status.Error, "github") {
		t.Fatalf("missing tag should keep the active revision with an error: %+v", status)
	}
	restored, err := configstore.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if restored.NativeRuleSets[0].URL != url || restored.NativeRuleSets[0].GeoSiteTags != "github" ||
		restored.NativeRuleSets[0].Digest != latest || restored.Groups[0].Target != model.TargetDirect ||
		!slices.Equal(restored.Groups[0].NativeRuleSets, []string{"geosite"}) {
		t.Fatalf("round trip lost the selection or route: %+v", restored.NativeRuleSets)
	}
	d.closeGeoSite()
	if err := d.refreshNativeSRS(ctx, "geosite", true); err == nil {
		t.Fatal("refresh unexpectedly reached an unavailable source")
	}
	if status := d.NativeSRSStatuses()[0]; status.ActiveDigest != latest || status.Error == "" {
		t.Fatalf("download failure should keep the active revision with an error: %+v", status)
	}
	stop()
	restarted, _ := startMemoryDaemon(t, path, &gateRunner{}, 256*memoryMiB)
	if status := restarted.NativeSRSStatuses()[0]; status.ActiveDigest != latest || status.RecoveryRequired {
		t.Fatalf("restart did not activate the last verified revision from disk: %+v", status)
	}
}

func installTestGeoSite(t *testing.T, d *Daemon, url, tag, domain string) {
	t.Helper()
	wireString := func(field protowire.Number, value string) []byte {
		return protowire.AppendString(protowire.AppendTag(nil, field, protowire.BytesType), value)
	}
	name := wireString(1, tag)
	domainRecord := protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), 3)
	domainRecord = append(domainRecord, wireString(2, domain)...)
	entry := append(name, wireString(2, string(domainRecord))...)
	database := wireString(1, string(entry))
	file, err := os.Create(filepath.Join(t.TempDir(), "geosite.dat"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { file.Close() })
	if _, err := file.Write(database); err != nil {
		t.Fatal(err)
	}
	catalog, err := resourceexchange.ReadGeoSite(file, int64(len(database)))
	if err != nil {
		t.Fatal(err)
	}
	d.nativeSRSWork.Lock()
	defer d.nativeSRSWork.Unlock()
	d.closeGeoSite()
	d.geoSite = geoSiteDownload{file: file, catalog: catalog, url: url, expires: time.Now().Add(time.Minute)}
}
