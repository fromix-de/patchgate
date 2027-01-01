package store

import (
	"context"
	"fmt"
	"time"

	core "github.com/fromix-de/libgate/store"
)

// ClientTraffic sums the requests of one client over a period.
type ClientTraffic struct {
	Requests int64
	Denied   int64
	// Hosts counts the distinct destinations.
	Hosts int64
}

// TrafficByClient returns the traffic of every client in [from, to), keyed
// by client address. Clients without requests are missing.
func (q Queries) TrafficByClient(ctx context.Context, from, to time.Time) (map[string]ClientTraffic, error) {
	rows, err := q.q.QueryContext(ctx,
		`SELECT client_ip, SUM(requests), SUM(CASE WHEN denied = 1 THEN requests ELSE 0 END), COUNT(DISTINCT host)
		 FROM stats_traffic WHERE hour >= ? AND hour < ? GROUP BY client_ip`, core.HourOf(from), core.HourCeil(to))
	if err != nil {
		return nil, fmt.Errorf("traffic by client: %w", err)
	}
	defer rows.Close()
	result := map[string]ClientTraffic{}
	for rows.Next() {
		var address string
		var traffic ClientTraffic
		if err := rows.Scan(&address, &traffic.Requests, &traffic.Denied, &traffic.Hosts); err != nil {
			return nil, fmt.Errorf("scan traffic: %w", err)
		}
		result[address] = traffic
	}
	return result, rows.Err()
}
