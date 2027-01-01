package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	core "github.com/fromix-de/libgate/store"
)

// LogEntry is one parsed Squid access log line.
type LogEntry struct {
	ID         int64
	Time       time.Time
	ElapsedMS  int64
	ClientIP   string
	ResultCode string
	HTTPStatus int
	Method     string
	URL        string
	Host       string
	MIME       string
	Denied     bool
	BumpMode   string // %ssl::bump_mode, "-" when not logged or not TLS
	ErrCode    string // %err_code, "-" when there was no error
}

// TLSHandling classifies an entry as "bump" (decrypted), "splice" (passed
// through without decryption) or "" (no TLS decision logged).
func (e LogEntry) TLSHandling() string {
	switch e.BumpMode {
	case "bump", "stare", "server-first", "client-first":
		return "bump"
	case "splice", "peek":
		return "splice"
	default:
		return ""
	}
}

// TLSStepRecord reports whether the entry is the extra CONNECT line Squid
// writes when it ends a TLS step (NONE_NONE/200 CONNECT with a bump mode).
// The outcome of the connection has its own lines (TCP_TUNNEL for a spliced
// connection, the decrypted requests for a bumped one), so this line is not
// counted in the statistics.
func (e LogEntry) TLSStepRecord() bool {
	return e.Method == "CONNECT" && e.HTTPStatus == 200 && strings.HasPrefix(e.ResultCode, "NONE") &&
		e.TLSHandling() != ""
}

// deniedFollowUp selects the lines DeniedFollowUp describes.
const deniedFollowUp = `method != 'CONNECT' AND http_status = 403 AND result_code LIKE 'NONE%'
	AND err_code = 'ERR_ACCESS_DENIED' AND url LIKE 'https://%'`

// DeniedFollowUp reports whether the entry only delivers the error page of a
// CONNECT that was denied before. With TLS inspection Squid opens the denied
// connection to show the page and logs its first request as NONE_NONE/403.
// The CONNECT line is always there and is the one counted; a request denied
// by itself inside an allowed connection is logged as TCP_DENIED.
func (e LogEntry) DeniedFollowUp() bool {
	return e.Method != "CONNECT" && e.HTTPStatus == 403 && strings.HasPrefix(e.ResultCode, "NONE") &&
		e.ErrCode == "ERR_ACCESS_DENIED" && strings.HasPrefix(e.URL, "https://")
}

// WithoutRequest reports whether the client closed the connection before it
// sent a request, for example a port check of a monitoring system.
func (e LogEntry) WithoutRequest() bool {
	return e.URL == "error:transaction-end-before-headers"
}

// ProtocolError reports whether Squid rejected the request because the
// client did not speak the expected protocol inside a decrypted connection.
func (e LogEntry) ProtocolError() bool {
	return e.ErrCode == "ERR_PROTOCOL_UNKNOWN"
}

// LogFilter restricts log listings. Zero values match all.
type LogFilter struct {
	DeniedOnly bool
	ClientIP   string
	Search     string
	BeforeID   int64
	Limit      int
}

// InsertLogEntry stores one entry and returns its id.
func (q Queries) InsertLogEntry(ctx context.Context, entry LogEntry) (int64, error) {
	id, err := core.InsertID(q.q.ExecContext(ctx,
		`INSERT INTO log_entries (ts_ms, elapsed_ms, client_ip, result_code, http_status, method, url, host, mime, denied,
		                          bump_mode, err_code)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		entry.Time.UnixMilli(), entry.ElapsedMS, entry.ClientIP, entry.ResultCode, entry.HTTPStatus,
		entry.Method, entry.URL, entry.Host, entry.MIME, entry.Denied, dashIfEmpty(entry.BumpMode), dashIfEmpty(entry.ErrCode)))
	return id, core.Wrap("insert log entry", err)
}

const logColumns = "id, ts_ms, elapsed_ms, client_ip, result_code, http_status, method, url, host, mime, denied, bump_mode, err_code"

func dashIfEmpty(value string) string {
	if value == "" {
		return "-"
	}
	return value
}

func scanLogEntry(row core.Row) (LogEntry, error) {
	var entry LogEntry
	var timestamp int64
	if err := row.Scan(&entry.ID, &timestamp, &entry.ElapsedMS, &entry.ClientIP, &entry.ResultCode,
		&entry.HTTPStatus, &entry.Method, &entry.URL, &entry.Host, &entry.MIME, &entry.Denied,
		&entry.BumpMode, &entry.ErrCode); err != nil {
		return LogEntry{}, err
	}
	entry.Time = time.UnixMilli(timestamp)
	return entry, nil
}

// ListLogEntries returns entries matching filter, newest first.
func (q Queries) ListLogEntries(ctx context.Context, filter LogFilter) ([]LogEntry, error) {
	search := strings.ToLower(strings.TrimSpace(filter.Search))
	rows, err := q.q.QueryContext(ctx, "SELECT "+logColumns+` FROM log_entries
		WHERE (? = 0 OR denied = 1)
		  AND (? = '' OR client_ip = ?)
		  AND (? = '' OR instr(lower(url), ?) > 0)
		  AND (? = 0 OR id < ?)
		ORDER BY id DESC LIMIT ?`,
		filter.DeniedOnly, filter.ClientIP, filter.ClientIP, search, search, filter.BeforeID, filter.BeforeID, filter.Limit)
	return core.List("log entries", scanLogEntry, rows, err)
}

// LogEntryByID returns one entry.
func (q Queries) LogEntryByID(ctx context.Context, id int64) (LogEntry, error) {
	return core.Get("log entry", scanLogEntry, q.q.QueryRowContext(ctx, "SELECT "+logColumns+" FROM log_entries WHERE id = ?", id))
}

// DeleteLogEntriesBefore removes entries older than cutoff.
func (q Queries) DeleteLogEntriesBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	result, err := q.q.ExecContext(ctx, "DELETE FROM log_entries WHERE ts_ms < ?", cutoff.UnixMilli())
	return core.Affected("delete old log entries", result, err)
}

// ForwardErrors are the error codes of Squid when it could not pass a
// request on, e.g. because the parent proxy is unreachable.
var ForwardErrors = []string{"ERR_CANNOT_FORWARD", "ERR_CONNECT_FAIL"}

// ForwardFailure returns the time of the latest request since since that
// Squid could not pass on, if no request was passed on successfully after
// it. ok is false when forwarding works or nothing failed.
func (q Queries) ForwardFailure(ctx context.Context, since time.Time) (at time.Time, ok bool, err error) {
	var latest sql.NullInt64
	err = q.q.QueryRowContext(ctx, `SELECT MAX(ts_ms) FROM log_entries
		WHERE ts_ms >= ? AND err_code IN (?, ?)
		AND ts_ms > COALESCE((SELECT MAX(ts_ms) FROM log_entries
			WHERE ts_ms >= ? AND denied = 0 AND err_code = '-' AND http_status BETWEEN 100 AND 499), 0)`,
		since.UnixMilli(), ForwardErrors[0], ForwardErrors[1], since.UnixMilli()).Scan(&latest)
	if err != nil {
		return time.Time{}, false, fmt.Errorf("forward failure: %w", err)
	}
	if !latest.Valid {
		return time.Time{}, false, nil
	}
	return time.UnixMilli(latest.Int64), true, nil
}
