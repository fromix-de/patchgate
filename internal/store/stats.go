package store

import (
	"context"
	"fmt"
	"time"

	core "github.com/fromix-de/libgate/store"
)

// Hourly statistics. Every log entry is counted in stats_traffic (by client
// and host) and in stats_results (by result code and method). Queries take a
// half-open interval [from, to) that is widened to whole hours.

type trafficKey struct {
	hour     int64
	clientIP string
	host     string
	denied   bool
}

type resultKey struct {
	hour       int64
	resultCode string
	method     string
	denied     bool
	tls        string
}

// AddStats counts entries in the hourly aggregates.
func (q Queries) AddStats(ctx context.Context, entries []LogEntry) error {
	traffic := map[trafficKey]int64{}
	results := map[resultKey]int64{}
	for _, entry := range entries {
		if entry.TLSStepRecord() || entry.DeniedFollowUp() {
			continue
		}
		hour := core.HourOf(entry.Time)
		traffic[trafficKey{hour, entry.ClientIP, entry.Host, entry.Denied}]++
		results[resultKey{hour, entry.ResultCode, entry.Method, entry.Denied, entry.TLSHandling()}]++
	}
	for key, count := range traffic {
		if _, err := q.q.ExecContext(ctx,
			`INSERT INTO stats_traffic (hour, client_ip, host, denied, requests) VALUES (?, ?, ?, ?, ?)
			 ON CONFLICT (hour, client_ip, host, denied) DO UPDATE SET requests = requests + excluded.requests`,
			key.hour, key.clientIP, key.host, key.denied, count); err != nil {
			return fmt.Errorf("add traffic stats: %w", err)
		}
	}
	for key, count := range results {
		if _, err := q.q.ExecContext(ctx,
			`INSERT INTO stats_results (hour, result_code, method, denied, tls, requests) VALUES (?, ?, ?, ?, ?, ?)
			 ON CONFLICT (hour, result_code, method, denied, tls) DO UPDATE SET requests = requests + excluded.requests`,
			key.hour, key.resultCode, key.method, key.denied, key.tls, count); err != nil {
			return fmt.Errorf("add result stats: %w", err)
		}
	}
	return nil
}

// DeleteStatsBefore removes aggregates of hours that start before cutoff.
func (q Queries) DeleteStatsBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	hour := core.HourOf(cutoff)
	var removed int64
	for _, statement := range []string{
		"DELETE FROM stats_traffic WHERE hour < ?",
		"DELETE FROM stats_results WHERE hour < ?",
	} {
		result, err := q.q.ExecContext(ctx, statement, hour)
		count, err := core.Affected("delete old stats", result, err)
		if err != nil {
			return removed, err
		}
		removed += count
	}
	return removed, nil
}

// StatsTotals summarizes a time range.
type StatsTotals struct {
	Requests int64
	Denied   int64
	Clients  int64
	Hosts    int64
}

// Totals returns the summary of [from, to).
func (q Queries) Totals(ctx context.Context, from, to time.Time) (StatsTotals, error) {
	var totals StatsTotals
	err := q.q.QueryRowContext(ctx,
		`SELECT COALESCE(SUM(requests), 0),
		        COALESCE(SUM(CASE WHEN denied = 1 THEN requests ELSE 0 END), 0),
		        COUNT(DISTINCT client_ip),
		        COUNT(DISTINCT NULLIF(host, ''))
		 FROM stats_traffic WHERE hour >= ? AND hour < ?`,
		core.HourOf(from), core.HourCeil(to)).Scan(&totals.Requests, &totals.Denied, &totals.Clients, &totals.Hosts)
	if err != nil {
		return StatsTotals{}, fmt.Errorf("stats totals: %w", err)
	}
	return totals, nil
}

// TopOrder selects how a top list is ranked.
type TopOrder int

const (
	// ByRequests ranks by all requests.
	ByRequests TopOrder = iota
	// ByDenied ranks by denied requests and omits rows without any.
	ByDenied
)

// The statements below differ only in fixed column and table names; no
// part of them is derived from input.
var topQueries = map[string]string{
	"client": topQuery("client_ip", "stats_traffic", ""),
	"host":   topQuery("host", "stats_traffic", "AND host <> ''"),
	"result": topQuery("result_code", "stats_results", ""),
	"method": topQuery("method", "stats_results", ""),
}

func topQuery(column, table, extra string) string {
	return `SELECT ` + column + `, SUM(requests) AS total,
	               SUM(CASE WHEN denied = 1 THEN requests ELSE 0 END) AS blocked
	        FROM ` + table + `
	        WHERE hour >= ? AND hour < ? ` + extra + `
	        GROUP BY ` + column + `
	        HAVING ? = 0 OR blocked > 0
	        ORDER BY CASE WHEN ? = 0 THEN total ELSE blocked END DESC, ` + column + `
	        LIMIT ?`
}

// TopClients ranks client addresses.
func (q Queries) TopClients(ctx context.Context, from, to time.Time, order TopOrder, limit int) ([]StatsCount, error) {
	return q.top(ctx, "client", from, to, order, limit)
}

// TopHosts ranks requested host names. Requests without a valid host name
// are not listed.
func (q Queries) TopHosts(ctx context.Context, from, to time.Time, order TopOrder, limit int) ([]StatsCount, error) {
	return q.top(ctx, "host", from, to, order, limit)
}

// TopResultCodes ranks Squid result codes.
func (q Queries) TopResultCodes(ctx context.Context, from, to time.Time, limit int) ([]StatsCount, error) {
	return q.top(ctx, "result", from, to, ByRequests, limit)
}

// TopMethods ranks HTTP methods.
func (q Queries) TopMethods(ctx context.Context, from, to time.Time, limit int) ([]StatsCount, error) {
	return q.top(ctx, "method", from, to, ByRequests, limit)
}

func (q Queries) top(ctx context.Context, dimension string, from, to time.Time, order TopOrder, limit int) ([]StatsCount, error) {
	deniedOnly := order == ByDenied
	rows, err := q.q.QueryContext(ctx, topQueries[dimension],
		core.HourOf(from), core.HourCeil(to), deniedOnly, deniedOnly, limit)
	return core.StatsCounts("top "+dimension, rows, err)
}

// Timeline returns the hours of [from, to) that have requests, oldest first.
func (q Queries) Timeline(ctx context.Context, from, to time.Time) ([]HourCount, error) {
	rows, err := q.q.QueryContext(ctx,
		`SELECT hour,
		        SUM(CASE WHEN denied = 0 THEN requests ELSE 0 END),
		        SUM(CASE WHEN denied = 1 THEN requests ELSE 0 END)
		 FROM stats_results WHERE hour >= ? AND hour < ?
		 GROUP BY hour ORDER BY hour`,
		core.HourOf(from), core.HourCeil(to))
	return core.HourCounts("statistics timeline", rows, err)
}

// TLSCounts returns the requests of decrypted connections and the
// connections that were passed through without decryption in [from, to).
func (q Queries) TLSCounts(ctx context.Context, from, to time.Time) (bumped, spliced int64, err error) {
	err = q.q.QueryRowContext(ctx,
		`SELECT COALESCE(SUM(CASE WHEN tls = 'bump' THEN requests ELSE 0 END), 0),
		        COALESCE(SUM(CASE WHEN tls = 'splice' THEN requests ELSE 0 END), 0)
		 FROM stats_results WHERE hour >= ? AND hour < ?`,
		core.HourOf(from), core.HourCeil(to)).Scan(&bumped, &spliced)
	if err != nil {
		return 0, 0, fmt.Errorf("tls counts: %w", err)
	}
	return bumped, spliced, nil
}

// RuleCounts returns the number of active rules and of those that expire
// before soon.
func (q Queries) RuleCounts(ctx context.Context, now, soon time.Time) (active, expiring int64, err error) {
	err = q.q.QueryRowContext(ctx,
		`SELECT COUNT(*), COALESCE(SUM(CASE WHEN expires_at IS NOT NULL AND expires_at <= ? THEN 1 ELSE 0 END), 0)
		 FROM rules WHERE expires_at IS NULL OR expires_at > ?`,
		core.UnixTime(soon), core.UnixTime(now)).Scan(&active, &expiring)
	if err != nil {
		return 0, 0, fmt.Errorf("count rules: %w", err)
	}
	return active, expiring, nil
}
