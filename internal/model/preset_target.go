package model

// GroupTarget resolves a pin without changing the group's policy scope. A stale
// ID must never become a different feed's exit, a standalone profile or direct.
func (c *Config) GroupTarget(g *Group) string {
	if g.SubscriptionMember == "" {
		return g.Target
	}
	if feed := c.SubscriptionByID(g.Target); feed != nil && !feed.Disabled {
		for i := range c.Connections {
			cn := &c.Connections[i]
			if cn.ID == g.SubscriptionMember && cn.Subscription == g.Target && !cn.Disabled {
				return cn.ID
			}
		}
	}
	return TargetBlock
}
