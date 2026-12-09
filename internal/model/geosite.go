package model

import (
	"errors"
	"regexp"
	"slices"
)

const MaxGeoSiteTagBytes = 96
const MaxGeoSiteTags = 32

var geoSiteTag = regexp.MustCompile(`^[a-z0-9][a-z0-9_.!@+-]*$`)

func ValidGeoSiteTag(tag string) bool {
	return len(tag) <= MaxGeoSiteTagBytes && geoSiteTag.MatchString(tag)
}

// ValidateGeoSiteTags bounds the selection before download and compilation.
func ValidateGeoSiteTags(tags []string) error {
	if len(tags) == 0 || len(tags) > MaxGeoSiteTags {
		return errors.New("select between 1 and 32 GeoSite categories")
	}
	for i, tag := range tags {
		if !ValidGeoSiteTag(tag) || slices.Contains(tags[:i], tag) {
			return errors.New("invalid or duplicate GeoSite category")
		}
	}
	return nil
}
