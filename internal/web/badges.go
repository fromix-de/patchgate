package web

import (
	"context"

	"github.com/fromix-de/libgate/webui"
)

// navBadges counts what waits on the pages of the side menu: hosts without a
// group, undecided destinations and exceptions that end within a day.
func (s *Server) navBadges(ctx context.Context) (map[string]webui.NavBadge, error) {
	now := s.Now()
	q := s.store.Q()
	clients, err := q.ListClients(ctx)
	if err != nil {
		return nil, err
	}
	members, err := q.Memberships(ctx, now)
	if err != nil {
		return nil, err
	}
	var newHosts int
	for _, c := range clients {
		if len(members[c.ID]) == 0 {
			newHosts++
		}
	}
	open, _, err := s.loadUndecided(ctx, "")
	if err != nil {
		return nil, err
	}
	expiring, err := q.ExpiringRules(ctx, now, now.Add(expiringWithin))
	if err != nil {
		return nil, err
	}
	badges := map[string]webui.NavBadge{}
	set := func(path string, count int, level string) {
		if count > 0 {
			badges[path] = webui.NavBadge{Count: count, Level: level}
		}
	}
	set("/clients", newHosts, "act")
	set("/log", len(open), "act")
	set("/rules", len(expiring), "soon")
	return badges, nil
}
