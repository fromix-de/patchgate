package web

import (
	"context"
	"time"

	"github.com/fromix-de/libgate/module/system"
	"github.com/fromix-de/libgate/webui"
)

// networks connects the approved networks with the policy. Like a host, a
// network can be in several groups.
func (s *Server) networks() *webui.Networks {
	return &webui.Networks{
		LogPath: "/log?client=",
		Change:  webui.CoreChange(s.applier.Change),
		Seen: func(ctx context.Context, since time.Time) (map[string]int64, error) {
			traffic, err := s.store.Q().TrafficByClient(ctx, since, s.Now())
			seen := make(map[string]int64, len(traffic))
			for address, count := range traffic {
				seen[address] = count.Requests
			}
			return seen, err
		},
		Allowed: system.AllowedClients(s.Server),
	}
}
