package configstore

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"golang.org/x/sys/unix"
	"gopkg.in/yaml.v3"
)

const legacyFixture = `# The installer and older versions use this full format.
schema_version: 1
api: {listen: '127.0.0.1:8086', token_file: '/opt/etc/keenproxy/token'}
lan: {interface: br0, wan: eth3}
dns:
  route: direct
  upstreams: ['https://1.1.1.1/dns-query']
filters:
  exceptions: [keep.example.org]
geoip:
  databases:
    - {id: dbip, enabled: true}
    - {id: runetfreedom-ru, enabled: true}
connections: []
ndms_profiles: [{id: 'guest-policy'}]
groups:
  - name: mixed
    target: direct
    entries: [domain.example.org, '203.0.113.0/24', unused.example.org]
    disabled_entries: [unused.example.org]
    ndms_profiles: ['guest-policy']
    preset: {id: sample, version: one, auto_update: true, base: [domain.example.org, unused.example.org]}
  - {name: ads, target: block, entries: [ads.example.org]}
  - {name: countries, target: direct, countries: [jp, us], disabled_countries: [us], except: true}
  - {name: categories, target: direct, categories: [ru-blocked]}
  - {name: disabled, target: direct, disabled: true, entries: [off.example.org]}
  - {name: empty, target: direct}
networks: [{name: lab, cidr: '192.0.2.0/24', mode: split}]
clients: []
`

func parseFixture(t *testing.T, raw []byte) *model.Config {
	t.Helper()
	cfg, err := model.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func candidate(t *testing.T, name string) *model.Config {
	t.Helper()
	return parseFixture(t, []byte("groups: [{name: "+name+", target: direct, entries: ["+name+".example.org]}]\n"))
}

func putFile(t *testing.T, path string, raw []byte) {
	t.Helper()
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func fileBytes(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func checkFile(t *testing.T, path string, raw []byte) {
	t.Helper()
	if !bytes.Equal(fileBytes(t, path), raw) {
		t.Errorf("unexpected contents after transaction: %s", path)
	}
}

func checkMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	st, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode() != want {
		t.Errorf("%s: mode %v, want %v", path, st.Mode(), want)
	}
}

func loadCurrent(t *testing.T, path string) *model.Config {
	t.Helper()
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func loadPrevious(t *testing.T, path string) *model.Config {
	t.Helper()
	cfg, err := Previous(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestFirewallBackendSaveLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	putFile(t, path, []byte("firewall: {backend: nftables}\n"))
	if err := Migrate(path); err != nil {
		t.Fatal(err)
	}
	cfg := loadCurrent(t, path)
	if got := cfg.Firewall.Backend; got != "nftables" {
		t.Fatalf("backend after migration = %q, want nftables", got)
	}

	cfg.Firewall.Backend = "iptables"
	saveConfig(t, path, cfg)
	cfg.Firewall.Backend = "iptables-nft"
	if err := Save(path, cfg); err == nil || !strings.Contains(err.Error(), "firewall.backend:") {
		t.Fatalf("saving unsupported backend: %v", err)
	}
	if got := loadCurrent(t, path).Firewall.Backend; got != "iptables" {
		t.Fatalf("current backend = %q, want iptables", got)
	}
	if got := loadPrevious(t, path).Firewall.Backend; got != "nftables" {
		t.Fatalf("previous backend = %q, want nftables", got)
	}
}

func TestDNSUDPFallbackSaveLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	putFile(t, path, []byte(`
connections:
  - id: tunnel
    type: singbox
    outbound: {type: socks, server: 192.0.2.10, server_port: 1080}
dns:
  route: connection
  connection: tunnel
  failure: direct
  upstreams: ['https://192.0.2.53/dns-query']
`))
	if err := Migrate(path); err != nil {
		t.Fatal(err)
	}
	cfg := loadCurrent(t, path)
	if got := cfg.DNS.UDPFallback; got != "" {
		t.Fatalf("fallback after migration = %q, want disabled", got)
	}

	const endpoint = "192.168.10.53:53"
	cfg.DNS.UDPFallback = endpoint
	saveConfig(t, path, cfg)
	cfg = loadCurrent(t, path)
	if got := cfg.DNS.UDPFallback; got != endpoint {
		t.Fatalf("saved fallback = %q, want %q", got, endpoint)
	}

	cfg.DNS.UDPFallback = ""
	saveConfig(t, path, cfg)
	if got := loadCurrent(t, path).DNS.UDPFallback; got != "" {
		t.Fatalf("fallback after clearing = %q, want disabled", got)
	}
	if got := loadPrevious(t, path).DNS.UDPFallback; got != endpoint {
		t.Fatalf("previous fallback = %q, want %q", got, endpoint)
	}
}

func saveConfig(t *testing.T, path string, cfg *model.Config) {
	t.Helper()
	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}
}

func checkConfig(t *testing.T, got, want *model.Config) {
	t.Helper()
	// Match the existing persistence semantics: model.Marshal normalizes
	// omitted and explicitly empty collections to the same YAML.
	x, err := got.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	y, err := want.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if got.SchemaVersion != 1 || got.Revision != "" || !bytes.Equal(x, y) {
		t.Errorf("assembled config differs:\n got %s\nwant %s", x, y)
	}
}

func rootManifest(t *testing.T, path string) manifest {
	t.Helper()
	m, err := decodeRoot(fileBytes(t, path))
	if err != nil || m.Rules == "" {
		t.Fatalf("expected managed root: %v", err)
	}
	return m
}

func objectPath(path, kind, ref string) string {
	return filepath.Join(path+".store", objectName(kind, ref))
}

func objectFiles(t *testing.T, path string) map[string][]byte {
	t.Helper()
	dir := path + ".store"
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	files := make(map[string][]byte, len(entries))
	for _, entry := range entries {
		files[entry.Name()] = fileBytes(t, filepath.Join(dir, entry.Name()))
	}
	return files
}

func TestUDPPortGroupsSurviveManagedSaveAndLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	cfg := parseFixture(t, []byte(`
intercept: {mode: tproxy}
groups:
  - {name: Domain, target: direct, entries: [work.example]}
  - {name: Media, target: direct, udp_ports: ["3478", "50000-50100"]}
  - {name: Off, target: direct, udp_ports: ["3479"], disabled: true}
`))
	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	stored, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(stored.Groups, cfg.Groups) {
		t.Fatalf("loaded groups = %+v, want %+v", stored.Groups, cfg.Groups)
	}
}

func TestPanelTLSPathsSurviveMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	putFile(t, path, []byte("api: {tls_cert_file: /etc/panel/cert.pem, tls_key_file: /etc/panel/key.pem}\n"))
	if err := Migrate(path); err != nil {
		t.Fatal(err)
	}
	cfg := loadCurrent(t, path)
	if cfg.API.TLSCertFile != "/etc/panel/cert.pem" || cfg.API.TLSKeyFile != "/etc/panel/key.pem" {
		t.Fatalf("managed settings lost TLS paths: %q, %q", cfg.API.TLSCertFile, cfg.API.TLSKeyFile)
	}
}

func TestWANsSurviveMigrationAndSnapshots(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	putFile(t, path, []byte("lan: {interface: br0, wan: ' eth+ '}\n"))
	if err := Migrate(path); err != nil {
		t.Fatal(err)
	}
	wantLegacy := model.LAN{Interface: "br0", WAN: " eth+ "}
	if got := loadCurrent(t, path).LAN; !reflect.DeepEqual(got, wantLegacy) {
		t.Fatalf("migration changed legacy LAN: %+v", got)
	}

	cfg := parseFixture(t, []byte(`lan: {interface: br0, wan: "", additional_wans: [ppp0, eth4]}`))
	saveConfig(t, path, cfg)
	wantMulti := model.LAN{Interface: "br0"}
	wantMulti.AdditionalWANs = []string{"ppp0", "eth4"}
	if got := loadCurrent(t, path).LAN; !reflect.DeepEqual(got, wantMulti) {
		t.Fatalf("managed settings lost WAN list: %+v", got)
	}
	if got := loadPrevious(t, path).LAN; !reflect.DeepEqual(got, wantLegacy) {
		t.Fatalf("previous changed legacy WAN: %+v", got)
	}

	cfg.LAN.WAN = "eth3"
	saveConfig(t, path, cfg)
	if got := loadPrevious(t, path).LAN; !reflect.DeepEqual(got, wantMulti) {
		t.Fatalf("previous lost WAN list or populated empty scalar: %+v", got)
	}
}

func TestConfirmedLANsSurviveManagedSaveAndPrevious(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	digest := strings.Repeat("12ab", 16)
	cfg := parseFixture(t, []byte("lan: {interface: br0, confirmed_lans: {br0: "+digest+"}, strict_ingress: true}"))
	checkConfirmation := func(c *model.Config) {
		t.Helper()
		if !c.LAN.StrictIngress || !reflect.DeepEqual(c.LAN.ConfirmedLANs, map[string]string{"br0": digest}) {
			t.Fatalf("stored LAN confirmation changed: %+v", c.LAN)
		}
	}
	clone := cfg.Clone()
	checkConfirmation(clone)
	delete(clone.LAN.ConfirmedLANs, "br0")
	checkConfirmation(cfg)

	saveConfig(t, path, cfg)
	checkConfirmation(loadCurrent(t, path))
	cfg.LAN.ConfirmedLANs = nil
	saveConfig(t, path, cfg)
	if got := loadCurrent(t, path).LAN; len(got.ConfirmedLANs) != 0 || !got.StrictIngress {
		t.Fatalf("revocation changed strict ingress or was not saved: %+v", got)
	}
	checkConfirmation(loadPrevious(t, path))
}

func TestDirectSourcesSurviveMigrationAndSnapshots(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	putFile(t, path, []byte(`
networks:
  - {name: LAN, cidr: 198.51.100.0/24, mode: split, direct_source_ipv4: 192.0.2.90, direct_source_ipv6: "2001:0DB8::90"}
clients:
  - {name: Source only, mac: "02:00:00:00:00:01", direct_source_ipv4: system, direct_source_ipv6: "2001:0DB8::78"}
`))
	check := func(cfg *model.Config, ipv4 string) {
		t.Helper()
		if len(cfg.Networks) != 1 || cfg.Networks[0].DirectSourceIPv4 != ipv4 || cfg.Networks[0].DirectSourceIPv6 != "2001:0DB8::90" ||
			len(cfg.Clients) != 1 || cfg.Clients[0].DirectSourceIPv4 != "system" || cfg.Clients[0].DirectSourceIPv6 != "2001:0DB8::78" ||
			cfg.Clients[0].Mode != "" || cfg.Clients[0].Target != "" {
			t.Fatalf("Direct source settings changed: networks=%+v clients=%+v", cfg.Networks, cfg.Clients)
		}
	}
	check(loadCurrent(t, path), "192.0.2.90")
	if err := Migrate(path); err != nil {
		t.Fatal(err)
	}
	cfg := loadCurrent(t, path)
	check(cfg, "192.0.2.90")
	cfg.Networks[0].DirectSourceIPv4 = "192.0.2.78"
	saveConfig(t, path, cfg)
	check(loadCurrent(t, path), "192.0.2.78")
	check(loadPrevious(t, path), "192.0.2.90")
}

func TestMigratePreservesRevisionsAndCompilerOutput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	old := []byte(legacyFixture)
	previous := []byte("# Older settings\r\ngroups: []\r\n")
	putFile(t, path, old)
	putFile(t, path+".previous", previous)
	wantCurrent, wantPrevious := parseFixture(t, old), parseFixture(t, previous)
	checkConfig(t, loadCurrent(t, path), wantCurrent)
	checkConfig(t, loadPrevious(t, path), wantPrevious)
	if legacy, err := Legacy(path); !legacy || err != nil {
		t.Fatalf("expected legacy root: %v, %v", legacy, err)
	}
	if managed, err := ConfirmManaged(path); managed || err != nil {
		t.Fatalf("legacy root treated as managed: %t, %v", managed, err)
	}
	checkFile(t, path, old)
	if _, err := os.Stat(path + ".store"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("legacy reads created a store: %v", err)
	}
	if err := Migrate(path); err != nil {
		t.Fatal(err)
	}
	got := loadCurrent(t, path)
	checkConfig(t, got, wantCurrent)
	checkConfig(t, loadPrevious(t, path), wantPrevious)
	for _, cfg := range []*model.Config{got, wantCurrent} {
		if cfg.Revision != "" {
			t.Fatal("runtime revision was persisted")
		}
	}
	before, err := compile.Compile(compile.Input{Config: wantCurrent, RuleSetDir: "/synthetic/rules"})
	if err != nil {
		t.Fatal(err)
	}
	after, err := compile.Compile(compile.Input{Config: got, RuleSetDir: "/synthetic/rules"})
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatalf("migration changed engine configuration, rule sets or firewall plan: %v", err)
	}
	checkFile(t, path+".previous", previous)
	checkFile(t, objectPath(path, backupPrefix, digest(old)), old)
	checkFile(t, objectPath(path, previousBackup, digest(previous)), previous)
	checkMode(t, path, 0o600)
	checkMode(t, path+".store", os.ModeDir|0o700)
	entries, err := os.ReadDir(path + ".store")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		checkMode(t, filepath.Join(path+".store", entry.Name()), 0o600)
	}
	root := fileBytes(t, path)
	if bytes.Contains(root, []byte("domain.example.org")) || !bytes.Contains(root, []byte("keep.example.org")) {
		t.Fatal("disk root did not separate groups from other settings")
	}
	if legacy, err := Legacy(path); legacy || err != nil {
		t.Fatalf("expected managed root: %v, %v", legacy, err)
	}
	if err := Migrate(path); err != nil {
		t.Fatal(err)
	}
	checkFile(t, path, root)
}

func TestMigrateRejectsSymlinkedLegacyPreviousSnapshot(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	target := filepath.Join(dir, "rollback.yaml")
	legacy := []byte(legacyFixture)
	previous := []byte("# Older settings\r\ngroups: []\r\n")
	putFile(t, path, legacy)
	putFile(t, target, previous)
	if err := os.Symlink(target, path+".previous"); err != nil {
		t.Fatal(err)
	}

	err := Migrate(path)
	if err == nil || !strings.HasPrefix(err.Error(), "rollback snapshot could not be read:") {
		t.Fatalf("migration with symlinked rollback snapshot: %v", err)
	}
	var pathErr *os.PathError
	if !errors.As(err, &pathErr) || pathErr.Path != path+".previous" {
		t.Fatalf("rollback snapshot read error = %v, pathErr = %#v, want path %s", err, pathErr, path+".previous")
	}
	checkFile(t, path, legacy)
	checkFile(t, target, previous)
	if linkTarget, err := os.Readlink(path + ".previous"); err != nil || linkTarget != target {
		t.Fatalf("legacy previous symlink changed: %q, %v", linkTarget, err)
	}
	if _, err := os.Lstat(path + ".store"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("store directory lstat = %v, want os.ErrNotExist", err)
	}
}

func TestFirstLegacySaveArchivesBothFiles(t *testing.T) {
	for _, previous := range []string{"# old snapshot\ngroups: []\n", "# Invalid previous YAML is still archived\n["} {
		path := filepath.Join(t.TempDir(), "router.yaml")
		old := []byte(legacyFixture)
		putFile(t, path, old)
		putFile(t, path+".previous", []byte(previous))
		next := candidate(t, "next")
		saveConfig(t, path, next)
		checkConfig(t, loadCurrent(t, path), next)
		checkConfig(t, loadPrevious(t, path), parseFixture(t, old))
		saveConfig(t, path, candidate(t, "later"))
		checkConfig(t, loadPrevious(t, path), next)
		checkFile(t, path+".previous", []byte(previous))
		checkFile(t, objectPath(path, backupPrefix, digest(old)), old)
		checkFile(t, objectPath(path, previousBackup, digest([]byte(previous))), []byte(previous))
	}
}

func TestMigratePreservesLegacyVersionDefaults(t *testing.T) {
	for _, raw := range []string{"schema_version: null\n", "schema_version: 1.0\n", "null\n"} {
		t.Run(raw, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			want := parseFixture(t, []byte(raw))
			putFile(t, path, []byte(raw))
			checkConfig(t, loadCurrent(t, path), want)
			if err := Migrate(path); err != nil {
				t.Fatal(err)
			}
			checkConfig(t, loadCurrent(t, path), want)
		})
	}
}

func TestFirstUnchangedSaveRetainsLegacyPrevious(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	current := []byte(legacyFixture)
	previous := []byte("groups: [{name: Previous, target: direct, entries: [previous.example]}]\n")
	putFile(t, path, current)
	putFile(t, path+".previous", previous)

	saveConfig(t, path, parseFixture(t, current))
	checkConfig(t, loadCurrent(t, path), parseFixture(t, current))
	checkConfig(t, loadPrevious(t, path), parseFixture(t, previous))
	checkFile(t, objectPath(path, backupPrefix, digest(current)), current)
}

func TestLegacyMigrationBeforeAndAfterCommitFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	old := []byte(legacyFixture)
	previous := []byte("# Older settings\ngroups: []\n")
	putFile(t, path, old)
	putFile(t, path+".previous", previous)
	if err := os.Mkdir(path+".store", 0o700); err != nil {
		t.Fatal(err)
	}
	// A byte-identical archive from an earlier attempt is not owned by this one.
	putFile(t, objectPath(path, backupPrefix, digest(old)), old)
	objects := objectFiles(t, path)
	failure := errors.New("synthetic migration failure")
	if err := saveAtFault(t, path, nil, renameRoot, failure); !errors.Is(err, failure) || errors.Is(err, ErrDurabilityUncertain) {
		t.Fatalf("precommit migration failure: %v", err)
	}
	checkFile(t, path, old)
	checkFile(t, path+".previous", previous)
	if !reflect.DeepEqual(objectFiles(t, path), objects) {
		t.Fatal("precommit migration changed the existing store objects")
	}
	if err := saveAtFault(t, path, nil, syncRoot, failure); !errors.Is(err, ErrDurabilityUncertain) {
		t.Fatalf("postcommit migration sync failure: %v", err)
	}
	root := fileBytes(t, path)
	if err := Migrate(path); err != nil {
		t.Fatal(err)
	}
	checkFile(t, path, root)
	checkFile(t, path+".previous", previous)
	checkFile(t, objectPath(path, backupPrefix, digest(old)), old)
	checkFile(t, objectPath(path, previousBackup, digest(previous)), previous)
	checkConfig(t, loadCurrent(t, path), parseFixture(t, old))
	checkConfig(t, loadPrevious(t, path), parseFixture(t, previous))
}

func TestSettingsChangeRetainsRulesAndChecksExistingRoot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	current := candidate(t, "current")
	saveConfig(t, path, current)
	rules := rootManifest(t, path).Rules
	root := fileBytes(t, path)
	broken := bytes.Replace(root, []byte(current.API.Listen), []byte("not-an-address"), 1)
	putFile(t, path, broken)
	next := current.Clone()
	next.API.Listen = "127.0.0.1:8087"
	if err := Save(path, next); err == nil {
		t.Fatal("settings-only save replaced corrupt current data")
	}
	checkFile(t, path, broken)
	putFile(t, path, root)
	invalid := next.Clone()
	invalid.Groups[0].Target = "unknown"
	if err := Save(path, invalid); err == nil {
		t.Fatal("save accepted an invalid candidate")
	}
	checkFile(t, path, root)
	saveConfig(t, path, next)
	if got := rootManifest(t, path).Rules; got != rules {
		t.Fatalf("settings-only save changed rules ref from %s to %s", rules, got)
	}
	checkConfig(t, loadCurrent(t, path), next)
	checkConfig(t, loadPrevious(t, path), current)
}

func TestNativeRuleSetRefreshPreservesRulesRefAndPrevious(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	cfg := candidate(t, "routing")
	saveConfig(t, path, cfg)
	before := cfg.Clone()

	cfg.NativeRuleSets = []model.NativeRuleSet{{
		ID: "remote", Name: "Remote list", Digest: strings.Repeat("a", 64),
		URL: "https://files.example/list.srs",
	}}
	cfg.Groups[0].NativeRuleSets = []string{"remote"}
	saveConfig(t, path, cfg)
	checkConfig(t, loadCurrent(t, path), cfg)
	checkConfig(t, loadPrevious(t, path), before)
	rules := rootManifest(t, path).Rules

	refreshed := cfg.Clone()
	refreshed.NativeRuleSets[0].Digest = strings.Repeat("b", 64)
	saveConfig(t, path, refreshed)
	if got := rootManifest(t, path).Rules; got != rules {
		t.Fatalf("digest-only refresh changed the group rules ref from %s to %s", rules, got)
	}
	checkConfig(t, loadCurrent(t, path), refreshed)
	checkConfig(t, loadPrevious(t, path), cfg)
}

func TestPrecommitFailuresPreserveCurrentAndPrevious(t *testing.T) {
	failure := errors.New("synthetic write failure")
	for _, at := range []string{writeObject, syncObject, stageRoot, syncRootFile, syncObjects, prepareRoot, renameRoot} {
		t.Run(at, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			previous, current, next := candidate(t, "previous"), candidate(t, "current"), candidate(t, "next")
			saveConfig(t, path, previous)
			saveConfig(t, path, current)
			root := fileBytes(t, path)
			objects := objectFiles(t, path)
			err := saveAtFault(t, path, next, at, failure)
			if !errors.Is(err, failure) || errors.Is(err, ErrDurabilityUncertain) {
				t.Fatalf("precommit failure: %v", err)
			}
			checkFile(t, path, root)
			if !reflect.DeepEqual(objectFiles(t, path), objects) {
				t.Fatal("precommit error changed the existing store objects")
			}
			checkConfig(t, loadCurrent(t, path), current)
			checkConfig(t, loadPrevious(t, path), previous)
			saveConfig(t, path, next)
			checkConfig(t, loadCurrent(t, path), next)
			checkConfig(t, loadPrevious(t, path), current)
		})
	}
}

func TestPrecommitFailureKeepsNewlyReachablePreviousRules(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	previous, current := candidate(t, "previous"), candidate(t, "current")
	saveConfig(t, path, previous)
	previousRules := objectPath(path, rulesPrefix, rootManifest(t, path).Rules)
	saveConfig(t, path, current)
	root, objects := fileBytes(t, path), objectFiles(t, path)
	if err := os.Remove(previousRules); err != nil {
		t.Fatal(err)
	}
	failure := errors.New("synthetic staged root failure")
	if err := saveAtFault(t, path, previous, stageRoot, failure); !errors.Is(err, failure) {
		t.Fatalf("precommit failure: %v", err)
	}
	checkFile(t, path, root)
	checkConfig(t, loadPrevious(t, path), previous)
	if !reflect.DeepEqual(objectFiles(t, path), objects) {
		t.Fatal("only the now-reachable rules should survive the failed save")
	}
}

func saveAtFault(t *testing.T, path string, cfg *model.Config, at string, failure error) error {
	t.Helper()
	s, err := openStore(path, unix.LOCK_EX)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	s.fault = func(step string) error {
		if step == at {
			return failure
		}
		return nil
	}
	return s.save(cfg)
}

func TestUncertainSyncRetryDoesNotRotatePrevious(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	before, current, next := candidate(t, "before"), candidate(t, "current"), candidate(t, "next")
	saveConfig(t, path, before)
	saveConfig(t, path, current)
	old := rootManifest(t, path)
	oldSnapshot := objectPath(path, snapshotPrefix, old.Previous)
	oldBytes := fileBytes(t, oldSnapshot)
	failure := errors.New("synthetic sync failure")
	err := saveAtFault(t, path, next, syncRoot, failure)
	if !errors.Is(err, failure) || !errors.Is(err, ErrDurabilityUncertain) {
		t.Fatalf("post-rename sync failure: %v", err)
	}
	root := fileBytes(t, path)
	checkConfig(t, loadCurrent(t, path), next)
	checkConfig(t, loadPrevious(t, path), current)
	checkFile(t, oldSnapshot, oldBytes)
	if err := saveAtFault(t, path, next, syncRoot, failure); !errors.Is(err, ErrDurabilityUncertain) {
		t.Fatalf("retry did not check directory durability: %v", err)
	}
	checkFile(t, oldSnapshot, oldBytes)
	if err := saveAtFault(t, path, before, stageRoot, failure); !errors.Is(err, failure) {
		t.Fatalf("different candidate failure: %v", err)
	}
	checkFile(t, oldSnapshot, oldBytes)
	saveConfig(t, path, loadCurrent(t, path))
	checkFile(t, path, root)
	checkConfig(t, loadPrevious(t, path), current)
	if _, err := os.Stat(oldSnapshot); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("obsolete snapshot was not reclaimed after confirmed commit: %v", err)
	}
}

func TestInterruptedProcessAndSharedReaderLock(t *testing.T) {
	if action := os.Getenv("KEENPROXY_CONFIGSTORE_TEST_ACTION"); action != "" {
		path := os.Getenv("KEENPROXY_CONFIGSTORE_TEST_PATH")
		if action == "reader" {
			if s, err := openStore(path, unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
				if s != nil {
					s.close()
				}
				t.Fatalf("exclusive lock was not held out by reader in another process: %v", err)
			}
			checkConfig(t, loadCurrent(t, path), candidate(t, "current"))
			return
		}
		s, err := openStore(path, unix.LOCK_EX)
		if err != nil {
			t.Fatal(err)
		}
		s.fault = func(step string) error {
			if step == action {
				os.Exit(29) // No deferred cleanup; the next process must recover.
			}
			return nil
		}
		t.Fatalf("did not interrupt child writer: %v", s.save(candidate(t, "next")))
	}
	run := func(t *testing.T, path, action string, exit int) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestInterruptedProcessAndSharedReaderLock$")
		cmd.Env = append(os.Environ(), "KEENPROXY_CONFIGSTORE_TEST_ACTION="+action, "KEENPROXY_CONFIGSTORE_TEST_PATH="+path)
		out, err := cmd.CombinedOutput()
		var child *exec.ExitError
		if exit == 0 && err == nil || errors.As(err, &child) && child.ExitCode() == exit {
			return
		}
		t.Fatalf("child %s: %v\n%s", action, err, out)
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	before, current, next := candidate(t, "before"), candidate(t, "current"), candidate(t, "next")
	saveConfig(t, path, before)
	saveConfig(t, path, current)
	func() {
		s, err := openStore(path, unix.LOCK_SH)
		if err != nil {
			t.Fatal(err)
		}
		defer s.close()
		run(t, path, "reader", 0)
	}()
	root := fileBytes(t, path)
	run(t, path, renameRoot, 29)
	checkFile(t, path, root)
	checkConfig(t, loadCurrent(t, path), current)
	checkConfig(t, loadPrevious(t, path), before)
	run(t, path, syncRoot, 29)
	checkConfig(t, loadCurrent(t, path), next)
	checkConfig(t, loadPrevious(t, path), current)
	root = fileBytes(t, path)
	objects := objectFiles(t, path)
	func() {
		s, err := openStore(path, unix.LOCK_EX)
		if err != nil {
			t.Fatal(err)
		}
		defer s.close()
		syncFailure := errors.New("synthetic restarted process sync failure")
		s.fault = func(step string) error {
			if step == syncRoot {
				return syncFailure
			}
			return nil
		}
		if managed, err := s.confirmManaged(); !managed || !errors.Is(err, ErrDurabilityUncertain) || !errors.Is(err, syncFailure) {
			t.Fatalf("confirmation after interrupted commit: %t, %v", managed, err)
		}
	}()
	if !reflect.DeepEqual(objectFiles(t, path), objects) {
		t.Fatal("failed confirmation deleted objects that could still be referenced")
	}
	if managed, err := ConfirmManaged(path); !managed || err != nil {
		t.Fatalf("retry confirmation: %t, %v", managed, err)
	}
	checkFile(t, path, root)
	checkConfig(t, loadPrevious(t, path), current)
	saveConfig(t, path, next)
	entries, err := os.ReadDir(path + ".store")
	if err != nil || len(entries) != 3 {
		t.Fatalf("durable root must retain only two rules and one snapshot: %v, %v", entries, err)
	}
}

func TestManagedCorruptionNeverUsesReplacementOrFallback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	previous, cfg := candidate(t, "older"), candidate(t, "current")
	saveConfig(t, path, previous)
	saveConfig(t, path, cfg)
	rootBytes := fileBytes(t, path)
	root := rootManifest(t, path)
	rulesPath := objectPath(path, rulesPrefix, root.Rules)
	rules := fileBytes(t, rulesPath)
	_, otherRules, err := splitConfig(previous)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range [][]byte{[]byte("[not YAML"), []byte("[]\n"), otherRules} {
		putFile(t, rulesPath, raw)
		if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "digest mismatch") {
			t.Fatalf("current rule substitution was accepted: %v", err)
		}
		if err := Save(path, previous); err == nil {
			t.Fatal("save discarded corrupt current data")
		}
		checkFile(t, path, rootBytes)
	}
	putFile(t, rulesPath, rules)
	snapshotPath := objectPath(path, snapshotPrefix, root.Previous)
	snapshot := fileBytes(t, snapshotPath)
	if err := os.Remove(snapshotPath); err != nil {
		t.Fatal(err)
	}
	if _, err := Previous(path); err == nil || errors.Is(err, ErrNoPrevious) {
		t.Fatalf("missing dependency treated as absent optional previous: %v", err)
	}
	putFile(t, snapshotPath, rootBytes)
	if _, err := Previous(path); err == nil || !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("previous snapshot substitution was accepted: %v", err)
	}
	putFile(t, snapshotPath, snapshot)
	previousRulesPath := objectPath(path, rulesPrefix, digest(otherRules))
	putFile(t, previousRulesPath, rules)
	if _, err := Previous(path); err == nil || !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("previous endpoint accepted substituted rules: %v", err)
	}
	if err := Migrate(path); err != nil {
		t.Fatalf("unrelated history corruption prevented confirming the active root: %v", err)
	}
	saveConfig(t, path, cfg)
	checkFile(t, path, rootBytes)
	putFile(t, previousRulesPath, otherRules)
	if err := os.Remove(rulesPath); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing current rules was treated as absent root: %v", err)
	}
	if err := Save(path, previous); err == nil {
		t.Fatal("save repaired a broken digest reference by overwriting the root")
	}
	checkFile(t, path, rootBytes)
	checkConfig(t, loadPrevious(t, path), previous)
	// A genuine save uses the valid active revision as its new previous.
	putFile(t, rulesPath, rules)
	putFile(t, previousRulesPath, rules)
	next := candidate(t, "next")
	saveConfig(t, path, next)
	checkConfig(t, loadCurrent(t, path), next)
	checkConfig(t, loadPrevious(t, path), cfg)
}

func TestStrictManagedYAML(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	saveConfig(t, path, candidate(t, "current"))
	original := fileBytes(t, path)
	m := rootManifest(t, path)
	for name, tc := range map[string]struct {
		raw  []byte
		want string
	}{
		"version type":        {raw: bytes.Replace(original, []byte("schema_version: 2"), []byte("schema_version: 2.0"), 1)},
		"unknown root field":  {raw: append(bytes.Clone(original), "unexpected: {}\n"...)},
		"extra document":      {raw: append(bytes.Clone(original), "---\n{}\n"...)},
		"null previous":       {raw: append(bytes.Clone(original), "previous: null\n"...)},
		"non-digest path":     {raw: bytes.Replace(original, []byte(m.Rules), []byte("../ambient.yaml"), 1)},
		"duplicate rules ref": {raw: append(bytes.Clone(original), "rules: "+m.Rules+"\n"...)},
		"embedded groups":     {raw: bytes.Replace(original, []byte("settings:\n"), []byte("settings:\n    groups: []\n"), 1)},
		"unknown setting":     {raw: bytes.Replace(original, []byte("settings:\n"), []byte("settings:\n    unexpected: true\n"), 1)},
		"tagged sequence root field": {
			raw:  append(bytes.Clone(original), "? !!str [x]\n: y\n"...),
			want: "expected a configuration field name",
		},
		"non-string root field": {
			raw:  bytes.Replace(original, []byte("rules: "+m.Rules), []byte("!!int rules: "+m.Rules), 1),
			want: "expected a configuration field name",
		},
		"tagged sequence settings key": {
			raw:  bytes.Replace(original, []byte("settings:\n"), []byte("settings:\n    ? !!str [x]\n    : y\n"), 1),
			want: "settings cannot contain groups, schema_version or non-field keys",
		},
		"non-string settings key": {
			raw:  bytes.Replace(original, []byte("settings:\n"), []byte("settings:\n    !!int unexpected: true\n"), 1),
			want: "settings cannot contain groups, schema_version or non-field keys",
		},
		"tagged sequence rules ref": {
			raw:  bytes.Replace(original, []byte(m.Rules), []byte("!!str []"), 1),
			want: "invalid or duplicate rules reference",
		},
		"non-string rules ref": {
			raw:  bytes.Replace(original, []byte(m.Rules), []byte("!!int "+m.Rules), 1),
			want: "invalid or duplicate rules reference",
		},
	} {
		t.Run(name, func(t *testing.T) {
			putFile(t, path, tc.raw)
			_, err := Load(path)
			if err == nil {
				t.Fatal("malformed root was accepted")
			}
			if tc.want != "" && !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
	quoted := bytes.Replace(original, []byte("rules: "+m.Rules), []byte("rules: \""+m.Rules+"\""), 1)
	putFile(t, path, quoted)
	if _, err := Load(path); err != nil {
		t.Fatalf("quoted rules reference was rejected: %v", err)
	}
	for _, rules := range []string{"", "null\n", "{}\n", "- null\n", "[]\n---\n[]\n", "- {name: sample, target: direct, unknown: field}\n"} {
		m.Rules = digest([]byte(rules))
		putFile(t, objectPath(path, rulesPrefix, m.Rules), []byte(rules))
		raw, err := yaml.Marshal(&m)
		if err != nil {
			t.Fatal(err)
		}
		putFile(t, path, raw)
		if _, err := Load(path); err == nil {
			t.Errorf("invalid rules YAML accepted at matching digest: %q", rules)
		}
	}
}

func TestSymlinkedStorageAndRootsAreRejected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	cfg := candidate(t, "current")
	saveConfig(t, path, cfg)
	m := rootManifest(t, path)
	for _, entry := range []string{path, path + ".store", objectPath(path, rulesPrefix, m.Rules)} {
		original := entry + ".held"
		if err := os.Rename(entry, original); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(original, entry); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Errorf("followed symlink reading %s", entry)
		}
		if err := Save(path, candidate(t, "next")); err == nil {
			t.Errorf("accepted symlink on save: %s", entry)
		}
		if err := os.Remove(entry); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(original, entry); err != nil {
			t.Fatal(err)
		}
		checkConfig(t, loadCurrent(t, path), cfg)
	}
}

func TestStoreNamespacesAndNoCleanupWithoutReadableRoot(t *testing.T) {
	dir := t.TempDir()
	path, other := filepath.Join(dir, "config.yaml"), filepath.Join(dir, "other.yaml")
	old, current, next := candidate(t, "old"), candidate(t, "current"), candidate(t, "next")
	if legacy, err := Legacy(path); !legacy || err != nil {
		t.Fatalf("missing root treated as managed: %v, %v", legacy, err)
	}
	saveConfig(t, path, old)
	saveConfig(t, path, current)
	saveConfig(t, other, current)
	saveConfig(t, other, old)
	m := rootManifest(t, path)
	retained := objectPath(path, snapshotPrefix, m.Previous)
	snap := fileBytes(t, retained)
	putFile(t, path, []byte("not a YAML mapping\n"))
	if err := Save(path, next); err == nil {
		t.Fatal("save replaced a corrupt root")
	}
	checkFile(t, retained, snap)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing legacy root unexpectedly migrated: %v", err)
	}
	checkFile(t, retained, snap)
	objects := objectFiles(t, path)
	failure := errors.New("synthetic first save failure")
	if err := saveAtFault(t, path, next, stageRoot, failure); !errors.Is(err, failure) {
		t.Fatalf("precommit first save failure: %v", err)
	}
	if !reflect.DeepEqual(objectFiles(t, path), objects) {
		t.Fatal("precommit error changed objects without a readable root")
	}
	saveConfig(t, path, next)
	checkFile(t, retained, snap)
	staged := filepath.Join(path+".store", tempPrefix+strings.Repeat("a", 32))
	putFile(t, staged, []byte("abandoned temporary root"))
	saveConfig(t, path, next)
	checkFile(t, retained, snap)
	if _, err := os.Stat(staged); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("commit confirmation left abandoned staging files: %v", err)
	}
	if _, err := Previous(path); !errors.Is(err, ErrNoPrevious) {
		t.Fatalf("fresh root inherited stale snapshot: %v", err)
	}
	checkConfig(t, loadCurrent(t, other), old)
	checkConfig(t, loadPrevious(t, other), current)
}
