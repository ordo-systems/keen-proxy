package amnezia

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCompressedActualSizeIsBounded(t *testing.T) {
	// The header deliberately lies: the actual decompressor must still stop.
	uri := encodeBytes(t, []byte(strings.Repeat("x", MaxDecodedSize+1)), true, false)
	raw, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(uri, "vpn://"))
	binary.BigEndian.PutUint32(raw[:4], 1)
	_, err := Import("vpn://" + base64.RawURLEncoding.EncodeToString(raw))
	require.ErrorIs(t, err, ErrInvalidProfile)
}

func TestCompressedIntegrity(t *testing.T) {
	uri := uriFor(t, exportObject(map[string]any{"config": nativeConfig}, "amnezia-awg2"), true, false)
	raw, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(uri, "vpn://"))
	badChecksum := append([]byte(nil), raw...)
	badChecksum[len(badChecksum)-1] ^= 0xff
	for _, data := range [][]byte{raw[:len(raw)-1], badChecksum, append(append([]byte(nil), raw...), 1)} {
		profiles, err := Import("vpn://" + base64.RawURLEncoding.EncodeToString(data))
		require.ErrorIs(t, err, ErrInvalidProfile)
		assert.Empty(t, profiles)
	}
}

func TestSecurityOptionsNeverDisappear(t *testing.T) {
	for _, client := range []map[string]any{
		{"config": nativeConfig, "HeaderProtectionKey": testKey},
		{"config": nativeConfig, "DisableCookies": "true"},
		{"config": nativeConfig, "H1": "201-202"},
		{"config": nativeConfig, "isObfuscationEnabled": false},
		{"config": strings.ReplaceAll(nativeConfig, "PresharedKey = "+testKey+"\n", ""), "psk_key": testKey},
		{"config": nativeConfig, "persistent_keep_alive": "10-20"},
		{"config": 7},
	} {
		profiles, err := Import(uriFor(t, exportObject(client, "amnezia-awg"), true, false))
		require.ErrorIs(t, err, ErrUnsupportedProfile)
		assert.Empty(t, profiles)
	}
}

func TestStructuredRejectsInjectionAndInvalidOptions(t *testing.T) {
	for _, patch := range []map[string]any{
		{"client_ip": "10.8.0.2\nPostUp = bad"},
		{"hostName": "vpn.example\nPostUp = bad"},
		{"psk_key": "not-a-key"},
		{"H1": "9-1"},
		{"I1": "<unknown secret>"},
		{"allowed_ips": []string{"not-a-prefix"}},
		{"RandomTrailers": "maybe"},
	} {
		client := map[string]any{"client_ip": "10.8.0.2", "client_priv_key": testKey, "server_pub_key": testKey, "hostName": "vpn.example", "port": 51820}
		for key, value := range patch {
			client[key] = value
		}
		profiles, err := Import(uriFor(t, exportObject(client, "amnezia-awg2"), true, false))
		require.Error(t, err, "invalid structured client accepted")
		assert.Empty(t, profiles, "invalid structured client accepted")
		assert.NotContains(t, err.Error(), "secret", "credential leak")
		assert.NotContains(t, err.Error(), "bad", "credential leak")
	}
}

func TestAdminContainersNeedClientMaterial(t *testing.T) {
	obj := exportObject(nil, "amnezia-awg2")
	obj["userName"], obj["password"] = "root", "ssh-secret"
	_, err := Import(uriFor(t, obj, true, false))
	require.ErrorIs(t, err, ErrAdminProfile)
}

func TestPremiumServiceHeaderIsClassifiedWithoutImportingIt(t *testing.T) {
	uri := uriFor(t, map[string]any{"config_version": 2, "auth_data": map[string]any{"api_key": "synthetic-service-secret"}}, true, false)
	raw, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(uri, "vpn://"))
	binary.BigEndian.PutUint32(raw[:4], 255)
	profiles, err := Import("vpn://" + base64.RawURLEncoding.EncodeToString(raw))
	require.ErrorIs(t, err, ErrServiceProfile, "service key must be identified, not imported")
	assert.Empty(t, profiles, "service key must be identified, not imported")
}

func TestServiceSignatureCannotRelaxStandaloneLengthChecks(t *testing.T) {
	uri := uriFor(t, exportObject(map[string]any{"config": nativeConfig}, "amnezia-awg2"), true, false)
	raw, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(uri, "vpn://"))
	binary.BigEndian.PutUint32(raw[:4], 255)
	_, err := Import("vpn://" + base64.RawURLEncoding.EncodeToString(raw))
	require.ErrorIs(t, err, ErrInvalidProfile, "standalone size mismatch accepted")
}

func TestCompressedExportAtDecodedLimit(t *testing.T) {
	obj := exportObject(map[string]any{"config": nativeConfig}, "amnezia-awg2")
	obj["description"] = ""
	small, err := json.Marshal(obj)
	require.NoError(t, err)
	obj["description"] = strings.Repeat("x", MaxDecodedSize-len(small))
	profiles, err := Import(uriFor(t, obj, true, false))
	require.NoError(t, err, "export at the decoded limit must preserve the client profile")
	require.Len(t, profiles, 1, "export at the decoded limit must preserve the client profile")
	assert.Equal(t, nativeConfig, profiles[0].AmneziaWG, "export at the decoded limit must preserve the client profile")
}

func TestStructuredExportRequiresBothClientKeys(t *testing.T) {
	for _, missing := range []string{"client_priv_key", "server_pub_key"} {
		t.Run(missing, func(t *testing.T) {
			client := map[string]any{"client_ip": "10.8.0.2", "client_priv_key": testKey, "server_pub_key": testKey, "hostName": "vpn.example", "port": 51820}
			delete(client, missing)
			profiles, err := Import(uriFor(t, exportObject(client, "amnezia-awg2"), true, false))
			require.ErrorIs(t, err, ErrInvalidProfile, "incomplete client material must be classified as invalid")
			assert.Empty(t, profiles, "incomplete client material must be classified as invalid")
		})
	}
}

func TestImportAcceptsURIAtRawCapWithOuterPadding(t *testing.T) {
	uri := uriFor(t, exportObject(map[string]any{"config": nativeConfig}, "amnezia-awg2"), false, false)
	pad := MaxURISize - len(uri)
	require.GreaterOrEqual(t, pad, 2, "fixture leaves no room for outer padding: %d", len(uri))
	padded := strings.Repeat("\n", pad/2) + uri + strings.Repeat(" ", pad-pad/2)
	require.Len(t, padded, MaxURISize)
	profiles, err := Import(padded)
	require.NoError(t, err, "URI at the raw cap must import after trim")
	require.Len(t, profiles, 1, "URI at the raw cap must import after trim")
	assert.Equal(t, nativeConfig, profiles[0].AmneziaWG, "URI at the raw cap must import after trim")
}

func TestStructuredRejectsUnknownServerSecurityOption(t *testing.T) {
	obj := exportObject(map[string]any{"client_ip": "10.8.0.2", "client_priv_key": testKey, "server_pub_key": testKey, "hostName": "vpn.example", "port": 51820}, "amnezia-awg2")
	awg := obj["containers"].([]any)[0].(map[string]any)["awg"].(map[string]any)
	awg["subnet_address"] = "10.8.1.0"
	awg["FutureSecurity"] = "secret-server-option"
	profiles, err := Import(uriFor(t, obj, true, false))
	require.ErrorIs(t, err, ErrUnsupportedProfile, "unknown server option accepted")
	assert.Empty(t, profiles, "unknown server option accepted")
	assert.NotContains(t, err.Error(), "secret-server-option", "server secret leaked")
}

func TestStructuredAcceptsPinnedServerMetadata(t *testing.T) {
	obj := exportObject(map[string]any{"client_ip": "10.8.0.2", "client_priv_key": testKey, "server_pub_key": testKey, "hostName": "vpn.example", "port": 51820}, "amnezia-awg2")
	awg := obj["containers"].([]any)[0].(map[string]any)["awg"].(map[string]any)
	awg["subnet_address"] = "10.8.1.0"
	awg["subnet_cidr"] = "24"
	awg["protocol_version"] = "2"
	awg["transport_proto"] = "udp"
	awg["isThirdPartyConfig"] = true
	awg["cascade_endpoint"] = "cascade.example"
	awg["cascade_port"] = "1"
	awg["S1"] = "0"
	profiles, err := Import(uriFor(t, obj, true, false))
	require.NoError(t, err, "pinned server metadata rejected")
	require.Len(t, profiles, 1, "pinned server metadata rejected")
	assert.Contains(t, profiles[0].AmneziaWG, "S1 = 0", "pinned server metadata rejected")
	assert.NotContains(t, profiles[0].AmneziaWG, "10.8.1.0", "admin metadata copied into the client profile")
	assert.NotContains(t, profiles[0].AmneziaWG, "cascade.example", "admin metadata copied into the client profile")
}

func TestStructuredRejectsNonUDPTransport(t *testing.T) {
	for _, transport := range []any{"tcp", nil, []string{"udp"}} {
		obj := exportObject(map[string]any{"client_ip": "10.8.0.2", "client_priv_key": testKey, "server_pub_key": testKey, "port": 51820}, "amnezia-awg2")
		obj["containers"].([]any)[0].(map[string]any)["awg"].(map[string]any)["transport_proto"] = transport
		profiles, err := Import(uriFor(t, obj, true, false))
		require.ErrorIs(t, err, ErrUnsupportedProfile, "unsupported outer transport accepted")
		assert.Empty(t, profiles, "unsupported outer transport accepted")
	}
}

func TestNativeConfigIgnoresUnknownServerBookkeeping(t *testing.T) {
	obj := exportObject(map[string]any{"config": nativeConfig}, "amnezia-awg")
	obj["containers"].([]any)[0].(map[string]any)["awg"].(map[string]any)["FutureSecurity"] = "secret-server-option"
	profiles, err := Import(uriFor(t, obj, true, false))
	require.NoError(t, err, "native config must stay authoritative")
	require.Len(t, profiles, 1, "native config must stay authoritative")
	assert.Equal(t, nativeConfig, profiles[0].AmneziaWG, "native config must stay authoritative")
}

func nativeAWGContainers(n int) []any {
	containers := make([]any, n)
	for i := range containers {
		containers[i] = map[string]any{"container": "amnezia-awg", "awg": map[string]any{"last_config": map[string]any{"config": nativeConfig}}}
	}
	return containers
}

func structuredExport(n int, dns string, stretchLast bool) map[string]any {
	containers := make([]any, n)
	for i := range containers {
		last := map[string]any{"client_ip": "10.8.0.2", "client_priv_key": testKey, "server_pub_key": testKey, "port": 51820}
		if stretchLast && i == n-1 {
			// One extra hostname byte lengthens only this profile's Endpoint line.
			last["hostName"] = "vvpn.example"
		}
		containers[i] = map[string]any{"container": "amnezia-awg", "awg": map[string]any{"last_config": last}}
	}
	return map[string]any{"format_version": 1, "hostName": "vpn.example", "dns1": dns, "containers": containers}
}

func TestImportAcceptsMaxAWGCandidates(t *testing.T) {
	containers := make([]any, 0, MaxAWGCandidates+2)
	ignored := map[string]any{"container": "amnezia-openvpn", "openvpn": map[string]any{"last_config": "ignored"}}
	containers = append(containers, ignored)
	containers = append(containers, nativeAWGContainers(MaxAWGCandidates)...)
	containers = append(containers, ignored)
	obj := map[string]any{"format_version": 1, "hostName": "vpn.example", "dns1": "1.1.1.1", "containers": containers}
	profiles, err := Import(uriFor(t, obj, false, false))
	require.NoError(t, err)
	require.Len(t, profiles, MaxAWGCandidates)
	for _, profile := range profiles {
		require.Equal(t, "amneziawg", profile.Type, "native profile text must stay authoritative")
		require.Equal(t, nativeConfig, profile.AmneziaWG, "native profile text must stay authoritative")
	}
}

func TestImportRejectsSurplusAWGCandidate(t *testing.T) {
	obj := map[string]any{"format_version": 1, "hostName": "vpn.example", "containers": nativeAWGContainers(MaxAWGCandidates + 1)}
	profiles, err := Import(uriFor(t, obj, false, false))
	require.ErrorIs(t, err, ErrInvalidProfile, "33 candidates")
	assert.Empty(t, profiles, "33 candidates")

	// The surplus container would be unsupported if it were built. Count must
	// reject it first so construction never reclassifies the export.
	containers := nativeAWGContainers(MaxAWGCandidates)
	containers = append(containers, map[string]any{"container": "amnezia-awg2", "awg": map[string]any{"last_config": map[string]any{"config": nativeConfig + "PostUp = secret\n"}}})
	obj["containers"] = containers
	profiles, err = Import(uriFor(t, obj, false, false))
	require.ErrorIs(t, err, ErrInvalidProfile, "surplus candidate was constructed")
	assert.NotErrorIs(t, err, ErrUnsupportedProfile, "surplus candidate was constructed")
	assert.Empty(t, profiles, "surplus candidate was constructed")
}

func TestImportRejectsSharedDNSAmplification(t *testing.T) {
	const candidates = 8
	require.Less(t, candidates, MaxAWGCandidates, "amplification fixture must stay inside the candidate cap")
	require.Zero(t, MaxAggregateProfileBytes%candidates, "amplification fixture must stay inside the candidate cap")
	probe := "1.1.1.1"
	probed, err := Import(uriFor(t, structuredExport(1, probe, false), false, false))
	require.NoError(t, err, "structured DNS metadata changed")
	require.Len(t, probed, 1, "structured DNS metadata changed")
	require.Contains(t, probed[0].AmneziaWG, "DNS = "+probe, "structured DNS metadata changed")
	grow := MaxAggregateProfileBytes/candidates - len(probed[0].AmneziaWG) + 1
	require.GreaterOrEqual(t, grow, 1, "probe profile %d exceeds an even share", len(probed[0].AmneziaWG))
	dns := probe + strings.Repeat(" ", grow)
	one, err := Import(uriFor(t, structuredExport(1, dns, false), false, false))
	require.NoError(t, err, "single profile must retain shared DNS")
	require.Len(t, one, 1, "single profile must retain shared DNS")
	require.Contains(t, one[0].AmneziaWG, "DNS = "+dns, "single profile must retain shared DNS")
	require.LessOrEqual(t, len(one[0].AmneziaWG), MaxAggregateProfileBytes, "fixture exceeded one profile budget: %d", len(one[0].AmneziaWG))
	profiles, err := Import(uriFor(t, structuredExport(candidates, dns, false), false, false))
	require.ErrorIs(t, err, ErrInvalidProfile, "amplified export accepted")
	assert.Empty(t, profiles, "amplified export accepted")
}

func TestImportAggregateProfileBytesBoundary(t *testing.T) {
	const candidates = 16
	require.LessOrEqual(t, candidates, MaxAWGCandidates, "boundary fixture does not divide the budget")
	require.Zero(t, MaxAggregateProfileBytes%candidates, "boundary fixture does not divide the budget")
	target := MaxAggregateProfileBytes / candidates
	probe := "1.1.1.1"
	probed, err := Import(uriFor(t, structuredExport(1, probe, false), false, false))
	require.NoError(t, err, "probe")
	require.Len(t, probed, 1, "probe")
	require.Contains(t, probed[0].AmneziaWG, "DNS = "+probe, "probe")
	grow := target - len(probed[0].AmneziaWG)
	require.GreaterOrEqual(t, grow, 0, "probe %d exceeds target %d", len(probed[0].AmneziaWG), target)
	dns := probe + strings.Repeat(" ", grow)
	profiles, err := Import(uriFor(t, structuredExport(candidates, dns, false), false, false))
	require.NoError(t, err, "exact budget")
	require.Len(t, profiles, candidates, "exact budget")
	total := 0
	for _, profile := range profiles {
		require.Contains(t, profile.AmneziaWG, "DNS = "+dns, "shared DNS was dropped from a structured profile")
		total += len(profile.AmneziaWG)
	}
	require.Equal(t, MaxAggregateProfileBytes, total)

	stretched, err := Import(uriFor(t, structuredExport(1, dns, true), false, false))
	require.NoError(t, err, "endpoint stretch must add one retained byte")
	require.Len(t, stretched, 1, "endpoint stretch must add one retained byte")
	require.Len(t, stretched[0].AmneziaWG, target+1, "endpoint stretch must add one retained byte")
	over, err := Import(uriFor(t, structuredExport(candidates, dns, true), false, false))
	require.ErrorIs(t, err, ErrInvalidProfile, "one byte over budget")
	assert.Empty(t, over, "one byte over budget")
}
