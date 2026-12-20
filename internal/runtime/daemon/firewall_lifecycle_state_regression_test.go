package daemon

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFirewallLifecycleStateRetainsResidualTableAfterClose(t *testing.T) {
	for _, tt := range []struct {
		name    string
		present *bool
		want    string
	}{
		{"unobserved table", nil, "inactive"},
		{"absent table", new(false), "inactive"},
		{"residual table", new(true), "incomplete"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := &Daemon{closed: true}
			d.mu.Lock()
			defer d.mu.Unlock()
			require.Equal(t, tt.want, d.firewallLifecycleStateLocked(false, tt.present), "closed firewall lifecycle state")
		})
	}
}
