package store

import (
	"context"
	"fmt"
	"time"

	core "github.com/fromix-de/libgate/store"
)

// Dismiss marks the denied requests to host up to log entry untilID as
// done. A later dismissal of the same host only moves the mark forward.
func (q Queries) Dismiss(ctx context.Context, host string, untilID int64, createdBy string, now time.Time) error {
	_, err := q.q.ExecContext(ctx, `INSERT INTO dismissed (host, until_id, created_by, created_at) VALUES (?, ?, ?, ?)
		ON CONFLICT (host) DO UPDATE SET until_id = MAX(until_id, excluded.until_id),
			created_by = excluded.created_by, created_at = excluded.created_at`,
		host, untilID, createdBy, core.UnixTime(now))
	return core.Wrap("dismiss", err)
}

// DismissedUntil returns for every dismissed host the last log entry that
// is marked as done.
func (q Queries) DismissedUntil(ctx context.Context) (map[string]int64, error) {
	rows, err := q.q.QueryContext(ctx, "SELECT host, until_id FROM dismissed")
	if err != nil {
		return nil, fmt.Errorf("list dismissed: %w", err)
	}
	defer rows.Close()
	until := map[string]int64{}
	for rows.Next() {
		var host string
		var id int64
		if err := rows.Scan(&host, &id); err != nil {
			return nil, fmt.Errorf("scan dismissed: %w", err)
		}
		until[host] = id
	}
	return until, rows.Err()
}
