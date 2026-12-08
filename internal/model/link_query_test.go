package model

import (
	"strings"
	"testing"
)

// Earlier releases dropped malformed query pairs, so saved links can contain
// them. Validation must keep such a configuration loadable for correction.
func TestValidateKeepsSavedLinkWithMalformedQuery(t *testing.T) {
	const link = "vless://11111111-2222-3333-4444-555555555555@h.example:443?security=tls&type=ws&path=/a;b"
	for name, yaml := range map[string]string{
		"enabled":  "connections: [{id: saved, type: link, link: '" + link + "'}]\n",
		"disabled": "connections: [{id: saved, type: link, disabled: true, link: '" + link + "'}]\n",
		"subscription member": "subscriptions: [{id: feed, url: 'https://feed.example/sub'}]\n" +
			"connections: [{id: saved, type: link, subscription: feed, link: '" + link + "'}]\n",
	} {
		if _, err := Parse([]byte(yaml)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	_, err := Parse([]byte("connections: [{id: saved, type: link, link: 'vless://u@h.example:443?type=kcp'}]\n"))
	if err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Errorf("other link errors must still be rejected, got %v", err)
	}
}
