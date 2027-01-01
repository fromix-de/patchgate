package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	core "github.com/fromix-de/libgate/store"
)

// This file holds the queries of the overview page: open decisions,
// anomaly data and the state matrix.

// DeniedPair is the newest denied request of one client to one host within a
// period, with the number of denied requests. The error page of a denied
// CONNECT (DeniedFollowUp) does not count as another one.
type DeniedPair struct {
	Latest LogEntry
	Count  int64
}

// DeniedPairs returns, for every client and host with denied requests since
// since, the newest of those requests and their number. Entries without a
// host (invalid or IPv6 destinations) are left out.
func (q Queries) DeniedPairs(ctx context.Context, since time.Time) ([]DeniedPair, error) {
	rows, err := q.q.QueryContext(ctx, `SELECT `+prefixed("l.", logColumns)+`, p.n FROM (
			SELECT MAX(id) AS id, MAX(1, SUM(NOT (`+deniedFollowUp+`))) AS n FROM log_entries
			WHERE denied = 1 AND ts_ms >= ? AND host != ''
			GROUP BY client_ip, host
		) p JOIN log_entries l ON l.id = p.id
		ORDER BY l.id DESC`, since.UnixMilli())
	return core.List("denied pairs", func(r core.Row) (DeniedPair, error) {
		var pair DeniedPair
		var timestamp int64
		entry := &pair.Latest
		err := r.Scan(&entry.ID, &timestamp, &entry.ElapsedMS, &entry.ClientIP, &entry.ResultCode,
			&entry.HTTPStatus, &entry.Method, &entry.URL, &entry.Host, &entry.MIME, &entry.Denied,
			&entry.BumpMode, &entry.ErrCode, &pair.Count)
		entry.Time = time.UnixMilli(timestamp)
		return pair, err
	}, rows, err)
}

// prefixed puts prefix in front of every column of a comma separated list.
func prefixed(prefix, columns string) string {
	parts := strings.Split(columns, ",")
	for index, part := range parts {
		parts[index] = prefix + strings.TrimSpace(part)
	}
	return strings.Join(parts, ", ")
}

// ClientHour is the number of requests of one client in one hour.
type ClientHour struct {
	Hour     time.Time
	ClientIP string
	Requests int64
	Denied   int64
}

// ClientHours returns the hourly totals of every client since since.
func (q Queries) ClientHours(ctx context.Context, since time.Time) ([]ClientHour, error) {
	rows, err := q.q.QueryContext(ctx,
		`SELECT hour, client_ip, SUM(requests), SUM(CASE WHEN denied = 1 THEN requests ELSE 0 END)
		 FROM stats_traffic WHERE hour >= ? GROUP BY hour, client_ip`, core.HourOf(since))
	return core.List("client hours", func(r core.Row) (ClientHour, error) {
		var row ClientHour
		var hour int64
		err := r.Scan(&hour, &row.ClientIP, &row.Requests, &row.Denied)
		row.Hour = time.Unix(hour, 0)
		return row, err
	}, rows, err)
}

// HostHour is the number of requests of one client to one host in one hour.
type HostHour struct {
	Hour     time.Time
	ClientIP string
	Host     string
	Denied   bool
	Requests int64
}

// HostHours returns the hourly traffic per client and host since since.
// deniedOnly restricts it to denied requests.
func (q Queries) HostHours(ctx context.Context, since time.Time, deniedOnly bool) ([]HostHour, error) {
	rows, err := q.q.QueryContext(ctx,
		`SELECT hour, client_ip, host, denied, requests FROM stats_traffic
		 WHERE hour >= ? AND (? = 0 OR denied = 1)`, core.HourOf(since), deniedOnly)
	return core.List("host hours", func(r core.Row) (HostHour, error) {
		var row HostHour
		var hour int64
		err := r.Scan(&hour, &row.ClientIP, &row.Host, &row.Denied, &row.Requests)
		row.Hour = time.Unix(hour, 0)
		return row, err
	}, rows, err)
}

// ConnectCount is the number of denied CONNECT requests of a client to one
// authority (host:port).
type ConnectCount struct {
	ClientIP  string
	Authority string
	Host      string
	Requests  int64
}

// DeniedConnects returns denied CONNECT requests since since, grouped by
// client and authority.
func (q Queries) DeniedConnects(ctx context.Context, since time.Time) ([]ConnectCount, error) {
	rows, err := q.q.QueryContext(ctx,
		`SELECT client_ip, url, host, COUNT(*) FROM log_entries
		 WHERE denied = 1 AND ts_ms >= ? AND method = 'CONNECT'
		 GROUP BY client_ip, url, host`, since.UnixMilli())
	return core.List("denied connects", func(r core.Row) (ConnectCount, error) {
		var row ConnectCount
		err := r.Scan(&row.ClientIP, &row.Authority, &row.Host, &row.Requests)
		return row, err
	}, rows, err)
}

// ExpiringRules returns rules that expire after now and before soon,
// soonest first.
func (q Queries) ExpiringRules(ctx context.Context, now, soon time.Time) ([]Rule, error) {
	rules, err := q.ListRules(ctx, RuleFilter{}, now)
	if err != nil {
		return nil, err
	}
	var result []Rule
	for _, entry := range rules {
		if !entry.ExpiresAt.IsZero() && entry.ExpiresAt.Before(soon) {
			result = append(result, entry)
		}
	}
	for i := 1; i < len(result); i++ {
		for j := i; j > 0 && result[j].ExpiresAt.Before(result[j-1].ExpiresAt); j-- {
			result[j], result[j-1] = result[j-1], result[j]
		}
	}
	return result, nil
}

// SetRuleExpiry changes when a rule expires; a zero time makes it permanent.
func (q Queries) SetRuleExpiry(ctx context.Context, id int64, expiresAt time.Time) error {
	expires := sql.NullInt64{Int64: core.UnixTime(expiresAt), Valid: !expiresAt.IsZero()}
	return core.Wrap("set rule expiry", core.AffectedOne(q.q.ExecContext(ctx,
		"UPDATE rules SET expires_at = ? WHERE id = ?", expires, id)))
}

// RuleCountsByTarget counts the active rules of every client and group.
func (q Queries) RuleCountsByTarget(ctx context.Context, now time.Time) (clients, groups map[int64]int, err error) {
	rows, err := q.q.QueryContext(ctx,
		`SELECT COALESCE(client_id, 0), COALESCE(group_id, 0), COUNT(*) FROM rules
		 WHERE expires_at IS NULL OR expires_at > ? GROUP BY client_id, group_id`, core.UnixTime(now))
	if err != nil {
		return nil, nil, fmt.Errorf("rule counts: %w", err)
	}
	defer rows.Close()
	clients, groups = map[int64]int{}, map[int64]int{}
	for rows.Next() {
		var clientID, groupID int64
		var count int
		if err := rows.Scan(&clientID, &groupID, &count); err != nil {
			return nil, nil, fmt.Errorf("scan rule count: %w", err)
		}
		if clientID > 0 {
			clients[clientID] = count
		} else {
			groups[groupID] = count
		}
	}
	return clients, groups, rows.Err()
}

// SetAssignment adds or removes one preset of a target, leaving the other
// assignments alone.
func (q Queries) SetAssignment(ctx context.Context, target Target, presetID int64, assigned bool, createdBy string,
	now time.Time) error {
	ids, err := q.AssignedPresetIDs(ctx, target)
	if err != nil {
		return err
	}
	var result []int64
	for _, id := range ids {
		if id != presetID {
			result = append(result, id)
		}
	}
	if assigned {
		result = append(result, presetID)
	}
	return q.SetAssignments(ctx, target, result, createdBy, now)
}
