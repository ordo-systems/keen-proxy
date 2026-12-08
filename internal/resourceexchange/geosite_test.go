package resourceexchange

import (
	"bytes"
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
