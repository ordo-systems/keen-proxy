package configstore

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
	require.NoError(t, err)
	return cfg
}

func candidate(t *testing.T, name string) *model.Config {
	t.Helper()
	return parseFixture(t, []byte("groups: [{name: "+name+", target: direct, entries: ["+name+".example.org]}]\n"))
}

func putFile(t *testing.T, path string, raw []byte) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, raw, 0o600))
}

func fileBytes(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	return raw
}

func checkFile(t *testing.T, path string, raw []byte) {
	t.Helper()
	assert.Equal(t, raw, fileBytes(t, path), "unexpected contents after transaction: %s", path)
}

func checkMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	st, err := os.Lstat(path)
	require.NoError(t, err)
	assert.Equal(t, want, st.Mode(), "%s: mode", path)
}

func loadCurrent(t *testing.T, path string) *model.Config {
	t.Helper()
	cfg, err := Load(path)
	require.NoError(t, err)
	return cfg
}

func loadPrevious(t *testing.T, path string) *model.Config {
	t.Helper()
	cfg, err := Previous(path)
	require.NoError(t, err)
	return cfg
}

func TestFirewallBackendSaveLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	putFile(t, path, []byte("firewall: {backend: nftables}\n"))
	require.NoError(t, Migrate(path))
	cfg := loadCurrent(t, path)
	require.Equal(t, "nftables", cfg.Firewall.Backend, "backend after migration")

	cfg.Firewall.Backend = "iptables"
	saveConfig(t, path, cfg)
	cfg.Firewall.Backend = "iptables-nft"
	require.ErrorContains(t, Save(path, cfg), "firewall.backend:", "saving unsupported backend")
	require.Equal(t, "iptables", loadCurrent(t, path).Firewall.Backend, "current backend")
	require.Equal(t, "nftables", loadPrevious(t, path).Firewall.Backend, "previous backend")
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
	require.NoError(t, Migrate(path))
	cfg := loadCurrent(t, path)
	require.Empty(t, cfg.DNS.UDPFallback, "fallback after migration")

	const endpoint = "192.168.10.53:53"
	cfg.DNS.UDPFallback = endpoint
	saveConfig(t, path, cfg)
	cfg = loadCurrent(t, path)
	require.Equal(t, endpoint, cfg.DNS.UDPFallback, "saved fallback")

	cfg.DNS.UDPFallback = ""
	saveConfig(t, path, cfg)
	require.Empty(t, loadCurrent(t, path).DNS.UDPFallback, "fallback after clearing")
	require.Equal(t, endpoint, loadPrevious(t, path).DNS.UDPFallback, "previous fallback")
}

func saveConfig(t *testing.T, path string, cfg *model.Config) {
	t.Helper()
	require.NoError(t, Save(path, cfg))
}

func checkConfig(t *testing.T, got, want *model.Config) {
	t.Helper()
	// Match the existing persistence semantics: model.Marshal normalizes
	// omitted and explicitly empty collections to the same YAML.
	x, err := got.Marshal()
	require.NoError(t, err)
	y, err := want.Marshal()
	require.NoError(t, err)
	assert.Equal(t, 1, got.SchemaVersion, "assembled config schema_version")
	assert.Empty(t, got.Revision, "assembled config revision")
	assert.Equal(t, string(y), string(x), "assembled config differs")
}

func rootManifest(t *testing.T, path string) manifest {
	t.Helper()
	m, err := decodeRoot(fileBytes(t, path))
	require.NoError(t, err, "expected managed root")
	require.NotEmpty(t, m.Rules, "expected managed root")
	return m
}

func objectPath(path, kind, ref string) string {
	return filepath.Join(path+".store", objectName(kind, ref))
}

func objectFiles(t *testing.T, path string) map[string][]byte {
	t.Helper()
	dir := path + ".store"
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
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
	require.NoError(t, Save(path, cfg))
	stored, err := Load(path)
	require.NoError(t, err)
	require.Equal(t, cfg.Groups, stored.Groups, "loaded groups")
}

func TestPanelTLSPathsSurviveMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	putFile(t, path, []byte("api: {tls_cert_file: /etc/panel/cert.pem, tls_key_file: /etc/panel/key.pem}\n"))
	require.NoError(t, Migrate(path))
	cfg := loadCurrent(t, path)
	require.Equal(t, "/etc/panel/cert.pem", cfg.API.TLSCertFile, "managed settings lost TLS cert path")
	require.Equal(t, "/etc/panel/key.pem", cfg.API.TLSKeyFile, "managed settings lost TLS key path")
}

func TestWANsSurviveMigrationAndSnapshots(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	putFile(t, path, []byte("lan: {interface: br0, wan: ' eth+ '}\n"))
	require.NoError(t, Migrate(path))
	wantLegacy := model.LAN{Interface: "br0", WAN: " eth+ "}
	require.Equal(t, wantLegacy, loadCurrent(t, path).LAN, "migration changed legacy LAN")

	cfg := parseFixture(t, []byte(`lan: {interface: br0, wan: "", additional_wans: [ppp0, eth4]}`))
	saveConfig(t, path, cfg)
	wantMulti := model.LAN{Interface: "br0"}
	wantMulti.AdditionalWANs = []string{"ppp0", "eth4"}
	require.Equal(t, wantMulti, loadCurrent(t, path).LAN, "managed settings lost WAN list")
	require.Equal(t, wantLegacy, loadPrevious(t, path).LAN, "previous changed legacy WAN")

	cfg.LAN.WAN = "eth3"
	saveConfig(t, path, cfg)
	require.Equal(t, wantMulti, loadPrevious(t, path).LAN, "previous lost WAN list or populated empty scalar")
}

func TestConfirmedLANsSurviveManagedSaveAndPrevious(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	digest := strings.Repeat("12ab", 16)
	cfg := parseFixture(t, []byte("lan: {interface: br0, confirmed_lans: {br0: "+digest+"}, strict_ingress: true}"))
	checkConfirmation := func(c *model.Config) {
		t.Helper()
		require.True(t, c.LAN.StrictIngress, "stored LAN confirmation changed: %+v", c.LAN)
		require.Equal(t, map[string]string{"br0": digest}, c.LAN.ConfirmedLANs, "stored LAN confirmation changed: %+v", c.LAN)
	}
	clone := cfg.Clone()
	checkConfirmation(clone)
	delete(clone.LAN.ConfirmedLANs, "br0")
	checkConfirmation(cfg)

	saveConfig(t, path, cfg)
	checkConfirmation(loadCurrent(t, path))
	cfg.LAN.ConfirmedLANs = nil
	saveConfig(t, path, cfg)
	got := loadCurrent(t, path).LAN
	require.Empty(t, got.ConfirmedLANs, "revocation was not saved: %+v", got)
	require.True(t, got.StrictIngress, "revocation changed strict ingress: %+v", got)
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
		require.Len(t, cfg.Networks, 1, "Direct source settings changed: networks=%+v clients=%+v", cfg.Networks, cfg.Clients)
		require.Equal(t, ipv4, cfg.Networks[0].DirectSourceIPv4, "Direct source settings changed: networks=%+v", cfg.Networks)
		require.Equal(t, "2001:0DB8::90", cfg.Networks[0].DirectSourceIPv6, "Direct source settings changed: networks=%+v", cfg.Networks)
		require.Len(t, cfg.Clients, 1, "Direct source settings changed: clients=%+v", cfg.Clients)
		require.Equal(t, "system", cfg.Clients[0].DirectSourceIPv4, "Direct source settings changed: clients=%+v", cfg.Clients)
		require.Equal(t, "2001:0DB8::78", cfg.Clients[0].DirectSourceIPv6, "Direct source settings changed: clients=%+v", cfg.Clients)
		require.Empty(t, cfg.Clients[0].Mode, "Direct source settings changed: clients=%+v", cfg.Clients)
		require.Empty(t, cfg.Clients[0].Target, "Direct source settings changed: clients=%+v", cfg.Clients)
	}
	check(loadCurrent(t, path), "192.0.2.90")
	require.NoError(t, Migrate(path))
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
	legacy, err := Legacy(path)
	require.NoError(t, err, "expected legacy root")
	require.True(t, legacy, "expected legacy root")
	managed, err := ConfirmManaged(path)
	require.NoError(t, err, "legacy root treated as managed")
	require.False(t, managed, "legacy root treated as managed")
	checkFile(t, path, old)
	_, err = os.Stat(path + ".store")
	require.ErrorIs(t, err, os.ErrNotExist, "legacy reads created a store")
	require.NoError(t, Migrate(path))
	got := loadCurrent(t, path)
	checkConfig(t, got, wantCurrent)
	checkConfig(t, loadPrevious(t, path), wantPrevious)
	for _, cfg := range []*model.Config{got, wantCurrent} {
		require.Empty(t, cfg.Revision, "runtime revision was persisted")
	}
	before, err := compile.Compile(compile.Input{Config: wantCurrent, RuleSetDir: "/synthetic/rules"})
	require.NoError(t, err)
	after, err := compile.Compile(compile.Input{Config: got, RuleSetDir: "/synthetic/rules"})
	require.NoError(t, err)
	require.Equal(t, before, after, "migration changed engine configuration, rule sets or firewall plan")
	checkFile(t, path+".previous", previous)
	checkFile(t, objectPath(path, backupPrefix, digest(old)), old)
	checkFile(t, objectPath(path, previousBackup, digest(previous)), previous)
	checkMode(t, path, 0o600)
	checkMode(t, path+".store", os.ModeDir|0o700)
	entries, err := os.ReadDir(path + ".store")
	require.NoError(t, err)
	for _, entry := range entries {
		checkMode(t, filepath.Join(path+".store", entry.Name()), 0o600)
	}
	root := fileBytes(t, path)
	require.NotContains(t, string(root), "domain.example.org", "disk root did not separate groups from other settings")
	require.Contains(t, string(root), "keep.example.org", "disk root did not separate groups from other settings")
	legacy, err = Legacy(path)
	require.NoError(t, err, "expected managed root")
	require.False(t, legacy, "expected managed root")
	require.NoError(t, Migrate(path))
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
	require.NoError(t, os.Symlink(target, path+".previous"))

	err := Migrate(path)
	require.Error(t, err, "migration with symlinked rollback snapshot")
	require.True(t, strings.HasPrefix(err.Error(), "rollback snapshot could not be read:"), "migration with symlinked rollback snapshot: %v", err)
	var pathErr *os.PathError
	require.ErrorAs(t, err, &pathErr, "rollback snapshot read error")
	require.Equal(t, path+".previous", pathErr.Path, "rollback snapshot read error path")
	checkFile(t, path, legacy)
	checkFile(t, target, previous)
	linkTarget, err := os.Readlink(path + ".previous")
	require.NoError(t, err, "legacy previous symlink changed")
	require.Equal(t, target, linkTarget, "legacy previous symlink changed")
	_, err = os.Lstat(path + ".store")
	require.ErrorIs(t, err, os.ErrNotExist, "store directory lstat")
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
			require.NoError(t, Migrate(path))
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
	require.NoError(t, os.Mkdir(path+".store", 0o700))
	// A byte-identical archive from an earlier attempt is not owned by this one.
	putFile(t, objectPath(path, backupPrefix, digest(old)), old)
	objects := objectFiles(t, path)
	failure := errors.New("synthetic migration failure")
	err := saveAtFault(t, path, nil, renameRoot, failure)
	require.ErrorIs(t, err, failure, "precommit migration failure")
	require.NotErrorIs(t, err, ErrDurabilityUncertain, "precommit migration failure")
	checkFile(t, path, old)
	checkFile(t, path+".previous", previous)
	require.Equal(t, objects, objectFiles(t, path), "precommit migration changed the existing store objects")
	require.ErrorIs(t, saveAtFault(t, path, nil, syncRoot, failure), ErrDurabilityUncertain, "postcommit migration sync failure")
	root := fileBytes(t, path)
	require.NoError(t, Migrate(path))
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
	require.Error(t, Save(path, next), "settings-only save replaced corrupt current data")
	checkFile(t, path, broken)
	putFile(t, path, root)
	invalid := next.Clone()
	invalid.Groups[0].Target = "unknown"
	require.Error(t, Save(path, invalid), "save accepted an invalid candidate")
	checkFile(t, path, root)
	saveConfig(t, path, next)
	require.Equal(t, rules, rootManifest(t, path).Rules, "settings-only save changed rules ref")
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
	require.Equal(t, rules, rootManifest(t, path).Rules, "digest-only refresh changed the group rules ref")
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
			require.ErrorIs(t, err, failure, "precommit failure")
			require.NotErrorIs(t, err, ErrDurabilityUncertain, "precommit failure")
			checkFile(t, path, root)
			require.Equal(t, objects, objectFiles(t, path), "precommit error changed the existing store objects")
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
	require.NoError(t, os.Remove(previousRules))
	failure := errors.New("synthetic staged root failure")
	require.ErrorIs(t, saveAtFault(t, path, previous, stageRoot, failure), failure, "precommit failure")
	checkFile(t, path, root)
	checkConfig(t, loadPrevious(t, path), previous)
	require.Equal(t, objects, objectFiles(t, path), "only the now-reachable rules should survive the failed save")
}

func saveAtFault(t *testing.T, path string, cfg *model.Config, at string, failure error) error {
	t.Helper()
	s, err := openStore(path, unix.LOCK_EX)
	require.NoError(t, err)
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
	require.ErrorIs(t, err, failure, "post-rename sync failure")
	require.ErrorIs(t, err, ErrDurabilityUncertain, "post-rename sync failure")
	root := fileBytes(t, path)
	checkConfig(t, loadCurrent(t, path), next)
	checkConfig(t, loadPrevious(t, path), current)
	checkFile(t, oldSnapshot, oldBytes)
	require.ErrorIs(t, saveAtFault(t, path, next, syncRoot, failure), ErrDurabilityUncertain, "retry did not check directory durability")
	checkFile(t, oldSnapshot, oldBytes)
	require.ErrorIs(t, saveAtFault(t, path, before, stageRoot, failure), failure, "different candidate failure")
	checkFile(t, oldSnapshot, oldBytes)
	saveConfig(t, path, loadCurrent(t, path))
	checkFile(t, path, root)
	checkConfig(t, loadPrevious(t, path), current)
	_, err = os.Stat(oldSnapshot)
	require.ErrorIs(t, err, os.ErrNotExist, "obsolete snapshot was not reclaimed after confirmed commit")
}

func TestInterruptedProcessAndSharedReaderLock(t *testing.T) {
	if action := os.Getenv("KEENPROXY_CONFIGSTORE_TEST_ACTION"); action != "" {
		path := os.Getenv("KEENPROXY_CONFIGSTORE_TEST_PATH")
		if action == "reader" {
			s, err := openStore(path, unix.LOCK_EX|unix.LOCK_NB)
			if s != nil {
				s.close()
			}
			require.ErrorIs(t, err, unix.EWOULDBLOCK, "exclusive lock was not held out by reader in another process")
			checkConfig(t, loadCurrent(t, path), candidate(t, "current"))
			return
		}
		s, err := openStore(path, unix.LOCK_EX)
		require.NoError(t, err)
		s.fault = func(step string) error {
			if step == action {
				os.Exit(29) // No deferred cleanup; the next process must recover.
			}
			return nil
		}
		require.Failf(t, "did not interrupt child writer", "%v", s.save(candidate(t, "next")))
	}
	run := func(t *testing.T, path, action string, exit int) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestInterruptedProcessAndSharedReaderLock$")
		cmd.Env = append(os.Environ(), "KEENPROXY_CONFIGSTORE_TEST_ACTION="+action, "KEENPROXY_CONFIGSTORE_TEST_PATH="+path)
		out, err := cmd.CombinedOutput()
		if exit == 0 {
			require.NoError(t, err, "child %s:\n%s", action, out)
			return
		}
		var child *exec.ExitError
		require.ErrorAs(t, err, &child, "child %s:\n%s", action, out)
		require.Equal(t, exit, child.ExitCode(), "child %s:\n%s", action, out)
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	before, current, next := candidate(t, "before"), candidate(t, "current"), candidate(t, "next")
	saveConfig(t, path, before)
	saveConfig(t, path, current)
	func() {
		s, err := openStore(path, unix.LOCK_SH)
		require.NoError(t, err)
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
		require.NoError(t, err)
		defer s.close()
		syncFailure := errors.New("synthetic restarted process sync failure")
		s.fault = func(step string) error {
			if step == syncRoot {
				return syncFailure
			}
			return nil
		}
		managed, err := s.confirmManaged()
		require.True(t, managed, "confirmation after interrupted commit")
		require.ErrorIs(t, err, ErrDurabilityUncertain, "confirmation after interrupted commit")
		require.ErrorIs(t, err, syncFailure, "confirmation after interrupted commit")
	}()
	require.Equal(t, objects, objectFiles(t, path), "failed confirmation deleted objects that could still be referenced")
	managed, err := ConfirmManaged(path)
	require.NoError(t, err, "retry confirmation")
	require.True(t, managed, "retry confirmation")
	checkFile(t, path, root)
	checkConfig(t, loadPrevious(t, path), current)
	saveConfig(t, path, next)
	entries, err := os.ReadDir(path + ".store")
	require.NoError(t, err, "durable root must retain only two rules and one snapshot")
	require.Len(t, entries, 3, "durable root must retain only two rules and one snapshot: %v", entries)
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
	require.NoError(t, err)
	for _, raw := range [][]byte{[]byte("[not YAML"), []byte("[]\n"), otherRules} {
		putFile(t, rulesPath, raw)
		_, err := Load(path)
		require.ErrorContains(t, err, "digest mismatch", "current rule substitution was accepted")
		require.Error(t, Save(path, previous), "save discarded corrupt current data")
		checkFile(t, path, rootBytes)
	}
	putFile(t, rulesPath, rules)
	snapshotPath := objectPath(path, snapshotPrefix, root.Previous)
	snapshot := fileBytes(t, snapshotPath)
	require.NoError(t, os.Remove(snapshotPath))
	_, err = Previous(path)
	require.Error(t, err, "missing dependency treated as absent optional previous")
	require.NotErrorIs(t, err, ErrNoPrevious, "missing dependency treated as absent optional previous")
	putFile(t, snapshotPath, rootBytes)
	_, err = Previous(path)
	require.ErrorContains(t, err, "digest mismatch", "previous snapshot substitution was accepted")
	putFile(t, snapshotPath, snapshot)
	previousRulesPath := objectPath(path, rulesPrefix, digest(otherRules))
	putFile(t, previousRulesPath, rules)
	_, err = Previous(path)
	require.ErrorContains(t, err, "digest mismatch", "previous endpoint accepted substituted rules")
	require.NoError(t, Migrate(path), "unrelated history corruption prevented confirming the active root")
	saveConfig(t, path, cfg)
	checkFile(t, path, rootBytes)
	putFile(t, previousRulesPath, otherRules)
	require.NoError(t, os.Remove(rulesPath))
	_, err = Load(path)
	require.Error(t, err, "missing current rules was treated as absent root")
	require.NotErrorIs(t, err, os.ErrNotExist, "missing current rules was treated as absent root")
	require.Error(t, Save(path, previous), "save repaired a broken digest reference by overwriting the root")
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
			require.Error(t, err, "malformed root was accepted")
			if tc.want != "" {
				require.ErrorContains(t, err, tc.want)
			}
		})
	}
	quoted := bytes.Replace(original, []byte("rules: "+m.Rules), []byte("rules: \""+m.Rules+"\""), 1)
	putFile(t, path, quoted)
	_, err := Load(path)
	require.NoError(t, err, "quoted rules reference was rejected")
	for _, rules := range []string{"", "null\n", "{}\n", "- null\n", "[]\n---\n[]\n", "- {name: sample, target: direct, unknown: field}\n"} {
		m.Rules = digest([]byte(rules))
		putFile(t, objectPath(path, rulesPrefix, m.Rules), []byte(rules))
		raw, err := yaml.Marshal(&m)
		require.NoError(t, err)
		putFile(t, path, raw)
		_, err = Load(path)
		assert.Error(t, err, "invalid rules YAML accepted at matching digest: %q", rules)
	}
}

func TestSymlinkedStorageAndRootsAreRejected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	cfg := candidate(t, "current")
	saveConfig(t, path, cfg)
	m := rootManifest(t, path)
	for _, entry := range []string{path, path + ".store", objectPath(path, rulesPrefix, m.Rules)} {
		original := entry + ".held"
		require.NoError(t, os.Rename(entry, original))
		require.NoError(t, os.Symlink(original, entry))
		_, err := Load(path)
		assert.Error(t, err, "followed symlink reading %s", entry)
		assert.Error(t, Save(path, candidate(t, "next")), "accepted symlink on save: %s", entry)
		require.NoError(t, os.Remove(entry))
		require.NoError(t, os.Rename(original, entry))
		checkConfig(t, loadCurrent(t, path), cfg)
	}
}

func TestStoreNamespacesAndNoCleanupWithoutReadableRoot(t *testing.T) {
	dir := t.TempDir()
	path, other := filepath.Join(dir, "config.yaml"), filepath.Join(dir, "other.yaml")
	old, current, next := candidate(t, "old"), candidate(t, "current"), candidate(t, "next")
	legacy, err := Legacy(path)
	require.NoError(t, err, "missing root treated as managed")
	require.True(t, legacy, "missing root treated as managed")
	saveConfig(t, path, old)
	saveConfig(t, path, current)
	saveConfig(t, other, current)
	saveConfig(t, other, old)
	m := rootManifest(t, path)
	retained := objectPath(path, snapshotPrefix, m.Previous)
	snap := fileBytes(t, retained)
	putFile(t, path, []byte("not a YAML mapping\n"))
	require.Error(t, Save(path, next), "save replaced a corrupt root")
	checkFile(t, retained, snap)
	require.NoError(t, os.Remove(path))
	require.ErrorIs(t, Migrate(path), os.ErrNotExist, "missing legacy root unexpectedly migrated")
	checkFile(t, retained, snap)
	objects := objectFiles(t, path)
	failure := errors.New("synthetic first save failure")
	require.ErrorIs(t, saveAtFault(t, path, next, stageRoot, failure), failure, "precommit first save failure")
	require.Equal(t, objects, objectFiles(t, path), "precommit error changed objects without a readable root")
	saveConfig(t, path, next)
	checkFile(t, retained, snap)
	staged := filepath.Join(path+".store", tempPrefix+strings.Repeat("a", 32))
	putFile(t, staged, []byte("abandoned temporary root"))
	saveConfig(t, path, next)
	checkFile(t, retained, snap)
	_, err = os.Stat(staged)
	require.ErrorIs(t, err, os.ErrNotExist, "commit confirmation left abandoned staging files")
	_, err = Previous(path)
	require.ErrorIs(t, err, ErrNoPrevious, "fresh root inherited stale snapshot")
	checkConfig(t, loadCurrent(t, other), old)
	checkConfig(t, loadPrevious(t, other), current)
}
