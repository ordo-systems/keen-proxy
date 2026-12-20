package resourceexchange

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/common/srs"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
)

func geoBytes(field protowire.Number, data []byte) []byte {
	return protowire.AppendBytes(protowire.AppendTag(nil, field, protowire.BytesType), data)
}

func TestGeoSiteCatalogAndSelection(t *testing.T) {
	var data []byte
	for _, tag := range []string{"GITHUB", "OPENAI"} {
		entry := geoBytes(1, []byte(tag))
		for kind, value := range []string{"keyword", "^regex$", "example.com", "exact.example"} {
			domain := protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), uint64(kind))
			domain = append(domain, geoBytes(2, []byte(value))...)
			entry = append(entry, geoBytes(2, domain)...)
		}
		data = append(data, geoBytes(1, entry)...)
	}
	catalog, err := ReadGeoSite(bytes.NewReader(data), int64(len(data)))
	require.NoError(t, err)
	require.Equal(t, []string{"github", "openai"}, catalog.Tags())
	raw, err := catalog.Compile([]string{"openai"})
	require.NoError(t, err)
	_, err = ValidateNativeSRS(raw)
	require.NoError(t, err)
	read, err := srs.Read(bytes.NewReader(raw), true)
	require.NoError(t, err)
	rule := read.Options.Rules[0].DefaultOptions
	require.Equal(t, []string{"exact.example"}, []string(rule.Domain))
	require.Equal(t, []string{"example.com"}, []string(rule.DomainSuffix))
	require.Equal(t, []string{"keyword"}, []string(rule.DomainKeyword))
	require.Equal(t, []string{"^regex$"}, []string(rule.DomainRegex))
	_, err = catalog.Compile([]string{"absent"})
	require.Error(t, err, "missing tag should fail compilation")
	_, err = ReadGeoSite(bytes.NewReader(data[:len(data)-1]), int64(len(data)-1))
	require.Error(t, err, "truncated catalog passed")
}

func TestGeoSiteCatalogSkipsUnsupportedAndAmbiguousTags(t *testing.T) {
	domain := geoBytes(2, []byte("example.com"))
	var data []byte
	for _, tag := range []string{"GITHUB", "bad/name", strings.Repeat("x", 97), "", "OPENAI", "github", "GitHub"} {
		entry := append(geoBytes(1, []byte(tag)), geoBytes(2, domain)...)
		data = append(data, geoBytes(1, entry)...)
	}
	catalog, err := ReadGeoSite(bytes.NewReader(data), int64(len(data)))
	require.NoError(t, err)
	require.Equal(t, []string{"openai"}, catalog.Tags())
	_, err = catalog.Compile([]string{"openai"})
	require.NoError(t, err)
	var unavailable *GeoSiteTagUnavailableError
	_, err = catalog.Compile([]string{"github"})
	require.ErrorAs(t, err, &unavailable, "ambiguous tag must be unavailable")
	require.Contains(t, unavailable.Error(), "github")
}

func TestGeoSiteUnsupportedCategoryIsUnavailable(t *testing.T) {
	domain := protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), 4)
	domain = append(domain, geoBytes(2, []byte("example.com"))...)
	entry := append(geoBytes(1, []byte("routes")), geoBytes(2, domain)...)
	data := geoBytes(1, entry)
	catalog, err := ReadGeoSite(bytes.NewReader(data), int64(len(data)))
	require.NoError(t, err)
	var unavailable *GeoSiteTagUnavailableError
	_, err = catalog.Compile([]string{"routes"})
	require.ErrorAs(t, err, &unavailable, "unsupported match type should make the category unavailable")
	require.Contains(t, unavailable.Error(), "unsupported GeoSite domain match type")
}

func TestGeoSiteMatcherKeyBudget(t *testing.T) {
	record := func(kind uint64, value string) []byte {
		domain := protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), kind)
		return geoBytes(2, append(domain, geoBytes(2, []byte(value))...))
	}
	entry := geoBytes(1, []byte("routes"))
	// Each suffix takes 127 bytes plus its marker. Repeated case variants
	// and exact keys already covered by a suffix are not written twice.
	for i := range 1024 {
		value := fmt.Sprintf("%04d.%s.%s.example", i, strings.Repeat("x", 56), strings.Repeat("x", 57))
		entry = append(entry, record(2, value)...)
		entry = append(entry, record(2, strings.ToUpper(value))...)
		entry = append(entry, record(3, value)...)
	}
	compile := func(entry []byte) ([]byte, error) {
		data := geoBytes(1, entry)
		catalog, err := ReadGeoSite(bytes.NewReader(data), int64(len(data)))
		require.NoError(t, err)
		return catalog.Compile([]string{"routes"})
	}
	raw, err := compile(entry)
	require.NoError(t, err)
	_, err = ValidateNativeSRS(raw)
	require.NoError(t, err, "matcher at the limit is not a valid native SRS")
	_, err = compile(append(entry, record(3, "a")...))
	require.ErrorContains(t, err, "matcher key size limit")
}
