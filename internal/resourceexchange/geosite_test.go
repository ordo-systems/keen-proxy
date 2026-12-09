package resourceexchange

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/common/srs"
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
	if err != nil {
		t.Fatal(err)
	}
	tags := catalog.Tags()
	if err != nil || len(tags) != 2 || tags[0] != "github" || tags[1] != "openai" {
		t.Fatalf("catalog: %v, %v", tags, err)
	}
	raw, err := catalog.Compile([]string{"openai"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateNativeSRS(raw); err != nil {
		t.Fatal(err)
	}
	read, err := srs.Read(bytes.NewReader(raw), true)
	if err != nil {
		t.Fatal(err)
	}
	rule := read.Options.Rules[0].DefaultOptions
	if len(rule.Domain) != 1 || rule.Domain[0] != "exact.example" ||
		len(rule.DomainSuffix) != 1 || rule.DomainSuffix[0] != "example.com" ||
		len(rule.DomainKeyword) != 1 || rule.DomainKeyword[0] != "keyword" ||
		len(rule.DomainRegex) != 1 || rule.DomainRegex[0] != "^regex$" {
		t.Fatalf("unexpected matchers: %+v", rule)
	}
	if _, err := catalog.Compile([]string{"absent"}); err == nil {
		t.Fatal("missing tag should fail compilation")
	}
	if _, err := ReadGeoSite(bytes.NewReader(data[:len(data)-1]), int64(len(data)-1)); err == nil {
		t.Fatal("truncated catalog passed")
	}
}

func TestGeoSiteCatalogSkipsUnsupportedAndAmbiguousTags(t *testing.T) {
	domain := geoBytes(2, []byte("example.com"))
	var data []byte
	for _, tag := range []string{"GITHUB", "bad/name", strings.Repeat("x", 97), "", "OPENAI", "github", "GitHub"} {
		entry := append(geoBytes(1, []byte(tag)), geoBytes(2, domain)...)
		data = append(data, geoBytes(1, entry)...)
	}
	catalog, err := ReadGeoSite(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	if tags := catalog.Tags(); !slices.Equal(tags, []string{"openai"}) {
		t.Fatalf("available tags: %v", tags)
	}
	if _, err := catalog.Compile([]string{"openai"}); err != nil {
		t.Fatal(err)
	}
	var unavailable *GeoSiteTagUnavailableError
	if _, err := catalog.Compile([]string{"github"}); !errors.As(err, &unavailable) || !strings.Contains(unavailable.Error(), "github") {
		t.Fatalf("ambiguous tag must be unavailable: %v", err)
	}
}

func TestGeoSiteUnsupportedCategoryIsUnavailable(t *testing.T) {
	domain := protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), 4)
	domain = append(domain, geoBytes(2, []byte("example.com"))...)
	entry := append(geoBytes(1, []byte("routes")), geoBytes(2, domain)...)
	data := geoBytes(1, entry)
	catalog, err := ReadGeoSite(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	var unavailable *GeoSiteTagUnavailableError
	if _, err := catalog.Compile([]string{"routes"}); !errors.As(err, &unavailable) ||
		!strings.Contains(unavailable.Error(), "unsupported GeoSite domain match type") {
		t.Fatalf("unsupported match type should make the category unavailable: %v", err)
	}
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
		if err != nil {
			t.Fatal(err)
		}
		return catalog.Compile([]string{"routes"})
	}
	raw, err := compile(entry)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateNativeSRS(raw); err != nil {
		t.Fatalf("matcher at the limit is not a valid native SRS: %v", err)
	}
	if _, err := compile(append(entry, record(3, "a")...)); err == nil || !strings.Contains(err.Error(), "matcher key size limit") {
		t.Fatalf("matcher over the limit = %v", err)
	}
}
