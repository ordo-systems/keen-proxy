package daemon

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/ordo-systems/keen-proxy/internal/platform/ndms"
)

const (
	ndmsURL         = ndms.DefaultURL
	ndmsCoreSocket  = ndms.DefaultSocketPath
	ndmsCatalogPath = ndms.CatalogPath
	ndmsHotspotPath = ndms.HotspotPath
	ndmsBodyLimit   = ndms.BodyLimit
	ndmsTimeout     = ndms.Timeout

	ndmsPlatform = ndms.ReasonPlatform
	ndmsAPI      = ndms.ReasonAPI
	ndmsAccess   = ndms.ReasonAccess
	ndmsFormat   = ndms.ReasonFormat
	ndmsRead     = ndms.ReasonRead
	ndmsMissing  = ndms.ReasonPolicyMissing
)

// ndmsSnapshot is a validated catalog and configured host table from one poll.
// A present MAC mapped to the empty string is a known host on the default policy.
type ndmsSnapshot struct {
	policies []NDMSPolicy
	hosts    map[string]string
}

func newNDMSClient() *http.Client {
	return ndms.NewHTTPClient()
}

func ndmsPlatformReady() bool {
	return ndms.PlatformReady()
}

func newNDMSReader() func(context.Context) (ndmsSnapshot, string) {
	client := newNDMSClient()
	return func(ctx context.Context) (ndmsSnapshot, string) {
		if !ndmsPlatformReady() {
			return ndmsSnapshot{}, ndmsPlatform
		}
		return readNDMSSnapshot(ctx, client, ndmsURL)
	}
}

func newNDMSDNSReader() func(context.Context) ([]ndms.DNSHost, string) {
	client := newNDMSClient()
	return func(ctx context.Context) ([]ndms.DNSHost, string) {
		if !ndmsPlatformReady() {
			return nil, ndmsPlatform
		}
		return ndms.ReadDNSHosts(ctx, client, ndmsURL)
	}
}

func readNDMSSnapshot(ctx context.Context, client *http.Client, base string) (ndmsSnapshot, string) {
	snapshot, reason := ndms.ReadSnapshot(ctx, client, base)
	if reason != "" {
		return ndmsSnapshot{}, reason
	}
	return ndmsSnapshot{policies: snapshot.Policies, hosts: snapshot.Hosts}, ""
}

func readNDMSObject(ctx context.Context, client *http.Client, url string) (map[string]json.RawMessage, string) {
	return ndms.ReadObject(ctx, client, url)
}

func ndmsObject(raw []byte) (map[string]json.RawMessage, bool) {
	return ndms.DecodeObject(raw)
}

func ndmsString(raw json.RawMessage) (string, bool) {
	return ndms.DecodeString(raw)
}
