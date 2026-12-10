package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/fromix-de/patchgate/internal/rule"
)

// ErrInvalidIgnore is returned when an ignore entry is neither a domain nor
// a wildcard.
var ErrInvalidIgnore = errors.New("only domains and wildcards can be ignored")

// Ignored is a blocked destination that should no longer be offered for
// approval. It stays blocked. Without client and group it applies to all
// hosts.
type Ignored struct {
	ID        int64
	Target    TargetInfo // zero target: all hosts
	Kind      rule.Kind  // domain or wildcard
	Value     string
	Note      string
	CreatedBy string
	CreatedAt time.Time
}

// AllHosts reports whether the entry applies to every host.
func (i Ignored) AllHosts() bool { return i.Target.ClientID == 0 && i.Target.GroupID == 0 }

// Matches reports whether the entry covers a request of a client in groups
// to host.
func (i Ignored) Matches(clientID int64, groupIDs []int64, host string) bool {
	if !HostMatches(i.Kind, i.Value, host) {
		return false
	}
	switch {
	case i.AllHosts():
		return true
	case i.Target.ClientID > 0:
		return i.Target.ClientID == clientID
	}
	for _, id := range groupIDs {
		if id == i.Target.GroupID {
			return true
		}
	}
	return false
}

// HostMatches reports whether a domain or wildcard value covers host. A
// wildcard ".example.com" covers example.com and every subdomain, like
// Squid's dstdomain.
func HostMatches(kind rule.Kind, value, host string) bool {
	switch kind {
	case rule.Domain:
		return host == value
	case rule.Wildcard:
		return host == value[1:] || strings.HasSuffix(host, value)
	}
	return false
}

// ListIgnored returns all ignore entries, newest first.
func (q Queries) ListIgnored(ctx context.Context) ([]Ignored, error) {
	rows, err := q.q.QueryContext(ctx, `SELECT i.id, COALESCE(i.client_id, 0), COALESCE(i.group_id, 0), `+targetNameSQL+`,
		i.kind, i.value, i.note, i.created_by, i.created_at
		FROM ignored i
		LEFT JOIN clients c ON c.id = i.client_id
		LEFT JOIN groups g ON g.id = i.group_id
		ORDER BY i.created_at DESC, i.id DESC`)
	if err != nil {
		return nil, fmt.Errorf("list ignored: %w", err)
	}
	defer rows.Close()
	var entries []Ignored
	for rows.Next() {
		var entry Ignored
		var created int64
		if err := rows.Scan(&entry.ID, &entry.Target.ClientID, &entry.Target.GroupID, &entry.Target.Name,
			&entry.Kind, &entry.Value, &entry.Note, &entry.CreatedBy, &created); err != nil {
			return nil, fmt.Errorf("scan ignored: %w", err)
		}
		entry.CreatedAt = fromUnix(created)
		entries = append(entries, entry)
	}
	return entries, rows.Err()
}

// IgnoredByID returns one ignore entry.
func (q Queries) IgnoredByID(ctx context.Context, id int64) (Ignored, error) {
	entries, err := q.ListIgnored(ctx)
	if err != nil {
		return Ignored{}, err
	}
	for _, entry := range entries {
		if entry.ID == id {
			return entry, nil
		}
	}
	return Ignored{}, ErrNotFound
}

// AddIgnored stores an ignore entry. target may be zero for all hosts. The
// value must be normalised by the caller.
func (q Queries) AddIgnored(ctx context.Context, target Target, kind rule.Kind, value, note, createdBy string,
	now time.Time) (int64, error) {
	if target.ClientID > 0 && target.GroupID > 0 {
		return 0, ErrInvalidTarget
	}
	if kind != rule.Domain && kind != rule.Wildcard {
		return 0, ErrInvalidIgnore
	}
	id, err := insertID(q.q.ExecContext(ctx,
		`INSERT INTO ignored (client_id, group_id, kind, value, note, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		sql.NullInt64{Int64: target.ClientID, Valid: target.ClientID > 0},
		sql.NullInt64{Int64: target.GroupID, Valid: target.GroupID > 0},
		kind, value, note, createdBy, unixTime(now)))
	return id, wrap("add ignored", err)
}

// DeleteIgnored removes an ignore entry.
func (q Queries) DeleteIgnored(ctx context.Context, id int64) error {
	err := affectedOne(q.q.ExecContext(ctx, "DELETE FROM ignored WHERE id = ?", id))
	if errors.Is(err, ErrNotFound) {
		return err
	}
	return wrap("delete ignored", err)
}

// IgnoredHits counts denied requests covered by each ignore entry since
// since. It reads the hourly statistics, so it is exact to the hour.
func (q Queries) IgnoredHits(ctx context.Context, entries []Ignored, members map[int64][]int64,
	clients map[string]Client, since time.Time) (map[int64]int64, error) {
	rows, err := q.q.QueryContext(ctx,
		`SELECT client_ip, host, SUM(requests) FROM stats_traffic WHERE denied = 1 AND hour >= ? GROUP BY client_ip, host`,
		hourOf(since))
	if err != nil {
		return nil, fmt.Errorf("ignored hits: %w", err)
	}
	defer rows.Close()
	hits := make(map[int64]int64, len(entries))
	for rows.Next() {
		var address, host string
		var requests int64
		if err := rows.Scan(&address, &host, &requests); err != nil {
			return nil, fmt.Errorf("scan ignored hits: %w", err)
		}
		client := clients[address]
		for _, entry := range entries {
			if entry.Matches(client.ID, members[client.ID], host) {
				hits[entry.ID] += requests
			}
		}
	}
	return hits, rows.Err()
}
