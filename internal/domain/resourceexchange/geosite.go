package resourceexchange

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/sagernet/sing-box/common/srs"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	"google.golang.org/protobuf/encoding/protowire"
)

// MaxGeoSiteBytes bounds the downloaded GeoSite database independently of SRS.
const MaxGeoSiteBytes = 32 << 20

const maxGeoSiteCategories = 8192

// GeoSite indexes the repeated GeoSite messages in an immutable V2Ray GeoSiteList.
type GeoSite struct {
	data    io.ReaderAt
	entries map[string]geoSiteSpan
}

type geoSiteSpan struct{ offset, size int64 }

// GeoSiteTagUnavailableError identifies an absent or unsupported selection
// in a successfully indexed catalog.
type GeoSiteTagUnavailableError struct{ tag, reason string }

func (e *GeoSiteTagUnavailableError) Error() string {
	return fmt.Sprintf("GeoSite category %q: %s", e.tag, e.reason)
}

var errGeoSiteDomainMatchUnsupported = errors.New("unsupported GeoSite domain match type")

// ReadGeoSite scans category names and offsets without retaining domain records.
func ReadGeoSite(data io.ReaderAt, size int64) (*GeoSite, error) {
	if size <= 0 || size > MaxGeoSiteBytes {
		return nil, errors.New("invalid GeoSite database size")
	}
	catalog := &GeoSite{data: data, entries: make(map[string]geoSiteSpan)}
	input := newGeoWire(data, 0, size)
	ambiguous := make(map[string]bool)
	categoryCount := 0
	for input.remaining > 0 {
		field, kind, n, err := input.field()
		if err != nil {
			return nil, err
		}
		if field == 1 {
			categoryCount++
			if kind != protowire.BytesType || n == 0 || categoryCount > maxGeoSiteCategories {
				return nil, errors.New("invalid GeoSite entry or too many categories")
			}
			span := geoSiteSpan{size - input.remaining, n}
			tag, err := geoSiteEntryTag(data, span)
			if err != nil {
				return nil, err
			}
			if tag != "" && !ambiguous[tag] {
				if _, exists := catalog.entries[tag]; exists {
					// Exclude every entry for a duplicate name to avoid changing its rules silently.
					delete(catalog.entries, tag)
					ambiguous[tag] = true
				} else {
					catalog.entries[tag] = span
				}
			}
		}
		if err := input.skip(n); err != nil {
			return nil, err
		}
	}
	if len(catalog.entries) == 0 {
		return nil, errors.New("no GeoSite categories found")
	}
	return catalog, nil
}

func geoSiteEntryTag(data io.ReaderAt, span geoSiteSpan) (string, error) {
	input := newGeoWire(data, span.offset, span.size)
	var tag string
	nameSeen := false
	for input.remaining > 0 {
		field, kind, n, err := input.field()
		if err != nil {
			return "", err
		}
		if field == 1 {
			if kind != protowire.BytesType || nameSeen {
				return "", errors.New("invalid GeoSite category name")
			}
			nameSeen = true
			if n <= model.MaxGeoSiteTagBytes {
				b, err := input.read(n)
				if err != nil {
					return "", err
				}
				tag = strings.ToLower(string(b))
				continue
			}
		}
		if err := input.skip(n); err != nil {
			return "", err
		}
	}
	if !model.ValidGeoSiteTag(tag) {
		return "", nil
	}
	return tag, nil
}

func (c *GeoSite) Tags() []string {
	tags := make([]string, 0, len(c.entries))
	for tag := range c.entries {
		tags = append(tags, tag)
	}
	slices.Sort(tags)
	return tags
}

// Compile converts the union of selected categories to a domain-only native SRS.
func (c *GeoSite) Compile(tags []string) ([]byte, error) {
	if err := model.ValidateGeoSiteTags(tags); err != nil {
		return nil, err
	}
	for _, tag := range tags {
		if _, ok := c.entries[tag]; !ok {
			return nil, &GeoSiteTagUnavailableError{tag: tag, reason: "missing or ambiguous in the database"}
		}
	}
	var predicates option.DefaultHeadlessRule
	budget := maxSRSMatcherKeyBytes * 4
	for _, tag := range tags {
		span := c.entries[tag]
		input := newGeoWire(c.data, span.offset, span.size)
		count := 0
		for input.remaining > 0 {
			field, kind, n, err := input.field()
			if err != nil {
				return nil, err
			}
			if field != 2 {
				if err := input.skip(n); err != nil {
					return nil, err
				}
				continue
			}
			if kind != protowire.BytesType || n == 0 || n > 16<<10 {
				return nil, fmt.Errorf("invalid domain record in GeoSite category %q", tag)
			}
			domain, err := input.read(n)
			if err != nil {
				return nil, err
			}
			used, err := addGeoSiteDomain(&predicates, domain)
			if err != nil {
				if errors.Is(err, errGeoSiteDomainMatchUnsupported) {
					return nil, &GeoSiteTagUnavailableError{tag: tag, reason: errGeoSiteDomainMatchUnsupported.Error()}
				}
				return nil, fmt.Errorf("GeoSite category %q: %w", tag, err)
			}
			budget -= used
			if budget < 0 {
				return nil, fmt.Errorf("GeoSite selection exceeds the domain size limit at %q", tag)
			}
			count++
		}
		if count == 0 {
			return nil, fmt.Errorf("GeoSite category %q is empty", tag)
		}
	}
	for _, values := range []*badoption.Listable[string]{&predicates.Domain, &predicates.DomainSuffix, &predicates.DomainKeyword, &predicates.DomainRegex} {
		slices.Sort(*values)
		*values = slices.Compact(*values)
	}
	// SRS v2 writes a marker per suffix and omits exact keys with the same
	// value as a suffix. Bound the writer's trie separately from parsed data.
	keyBytes := 0
	for _, value := range predicates.DomainSuffix {
		keyBytes += len(value) + 1
	}
	for _, value := range predicates.Domain {
		if _, covered := slices.BinarySearch(predicates.DomainSuffix, value); !covered {
			keyBytes += len(value)
		}
	}
	if keyBytes > maxSRSMatcherKeyBytes {
		return nil, errors.New("GeoSite selection exceeds the native SRS matcher key size limit")
	}
	if len(predicates.DomainKeyword) > maxNativeSRSKeywords || len(predicates.DomainRegex) > maxNativeSRSRegexes {
		return nil, errors.New("GeoSite selection exceeds the native SRS keyword or regex limit")
	}
	rules := option.PlainRuleSet{Rules: []option.HeadlessRule{{Type: "default", DefaultOptions: predicates}}}
	var result bytes.Buffer
	if err := srs.Write(&result, rules, singBoxExportVersion); err != nil {
		return nil, errors.New("could not encode GeoSite rules")
	}
	return result.Bytes(), nil
}

func addGeoSiteDomain(out *option.DefaultHeadlessRule, input []byte) (int, error) {
	var kind uint64
	var value string
	for len(input) > 0 {
		num, typ, n := protowire.ConsumeTag(input)
		if n < 0 {
			return 0, errors.New("invalid GeoSite domain field")
		}
		input = input[n:]
		switch {
		case num == 1 && typ == protowire.VarintType:
			kind, n = protowire.ConsumeVarint(input)
		case num == 2 && typ == protowire.BytesType:
			var b []byte
			b, n = protowire.ConsumeBytes(input)
			value = string(b)
		default:
			n = protowire.ConsumeFieldValue(num, typ, input)
		}
		if n < 0 {
			return 0, errors.New("invalid GeoSite domain field")
		}
		input = input[n:]
	}
	if value == "" || len(value) > maxNativeSRSRegexBytes || !utf8.ValidString(value) || strings.ContainsFunc(value, unicode.IsControl) {
		return 0, errors.New("invalid GeoSite domain value")
	}
	var dst *badoption.Listable[string]
	switch kind {
	case 0:
		dst = &out.DomainKeyword
	case 1:
		dst = &out.DomainRegex
	case 2:
		dst = &out.DomainSuffix
		value = strings.ToLower(value)
	case 3:
		dst = &out.Domain
		value = strings.ToLower(value)
	default:
		return 0, errGeoSiteDomainMatchUnsupported
	}
	*dst = append(*dst, value)
	return len(value) + 1, nil
}

type geoWire struct {
	reader    *bufio.Reader
	remaining int64
}

func newGeoWire(data io.ReaderAt, offset, size int64) *geoWire {
	return &geoWire{bufio.NewReaderSize(io.NewSectionReader(data, offset, size), 1024), size}
}

func (w *geoWire) ReadByte() (byte, error) {
	if w.remaining == 0 {
		return 0, io.ErrUnexpectedEOF
	}
	b, err := w.reader.ReadByte()
	if err == nil {
		w.remaining--
	}
	return b, err
}

// field consumes framing and returns the payload length (zero for a consumed varint).
func (w *geoWire) field() (protowire.Number, protowire.Type, int64, error) {
	tag, err := binary.ReadUvarint(w)
	if err != nil || tag>>3 == 0 || tag>>3 > uint64(protowire.MaxValidNumber) {
		return 0, 0, 0, errors.New("invalid GeoSite protobuf field")
	}
	kind := protowire.Type(tag & 7)
	var n uint64
	switch kind {
	case protowire.VarintType:
		_, err = binary.ReadUvarint(w)
	case protowire.Fixed32Type:
		n = 4
	case protowire.Fixed64Type:
		n = 8
	case protowire.BytesType:
		n, err = binary.ReadUvarint(w)
	default:
		err = errors.New("unsupported wire type")
	}
	if err != nil || n > uint64(w.remaining) {
		return 0, 0, 0, errors.New("truncated or invalid GeoSite protobuf field")
	}
	return protowire.Number(tag >> 3), kind, int64(n), nil
}

func (w *geoWire) skip(n int64) error {
	consumed, err := io.CopyN(io.Discard, w.reader, n)
	w.remaining -= consumed
	if err != nil {
		return errors.New("truncated GeoSite database")
	}
	return nil
}

func (w *geoWire) read(n int64) ([]byte, error) {
	b := make([]byte, n)
	consumed, err := io.ReadFull(w.reader, b)
	w.remaining -= int64(consumed)
	if err != nil {
		return nil, errors.New("truncated GeoSite database")
	}
	return b, nil
}
