package daemon

import "testing"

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
			if got := d.firewallLifecycleStateLocked(false, tt.present); got != tt.want {
				t.Fatalf("closed firewall lifecycle state = %q, want %q", got, tt.want)
			}
		})
	}
}
