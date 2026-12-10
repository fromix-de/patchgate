package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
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
	id, err := insertID(q.q.ExecContext(ctx,
		`INSERT INTO log_entries (ts_ms, elapsed_ms, client_ip, result_code, http_status, method, url, host, mime, denied,
		                          bump_mode, err_code)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		entry.Time.UnixMilli(), entry.ElapsedMS, entry.ClientIP, entry.ResultCode, entry.HTTPStatus,
		entry.Method, entry.URL, entry.Host, entry.MIME, entry.Denied, dashIfEmpty(entry.BumpMode), dashIfEmpty(entry.ErrCode)))
	return id, wrap("insert log entry", err)
}

const logColumns = "id, ts_ms, elapsed_ms, client_ip, result_code, http_status, method, url, host, mime, denied, bump_mode, err_code"

func dashIfEmpty(value string) string {
	if value == "" {
		return "-"
	}
	return value
}

func scanLogEntry(row interface{ Scan(...any) error }) (LogEntry, error) {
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
	if err != nil {
		return nil, fmt.Errorf("list log entries: %w", err)
	}
	defer rows.Close()
	var entries []LogEntry
	for rows.Next() {
		entry, err := scanLogEntry(rows)
		if err != nil {
			return nil, fmt.Errorf("scan log entry: %w", err)
		}
		entries = append(entries, entry)
	}
	return entries, rows.Err()
}

// LogEntryByID returns one entry.
func (q Queries) LogEntryByID(ctx context.Context, id int64) (LogEntry, error) {
	entry, err := scanLogEntry(q.q.QueryRowContext(ctx, "SELECT "+logColumns+" FROM log_entries WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return LogEntry{}, ErrNotFound
	}
	if err != nil {
		return LogEntry{}, fmt.Errorf("get log entry: %w", err)
	}
	return entry, nil
}

// DeleteLogEntriesBefore removes entries older than cutoff.
func (q Queries) DeleteLogEntriesBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	result, err := q.q.ExecContext(ctx, "DELETE FROM log_entries WHERE ts_ms < ?", cutoff.UnixMilli())
	if err != nil {
		return 0, fmt.Errorf("delete old log entries: %w", err)
	}
	return result.RowsAffected()
}

// AuditEntry records a change made through the web interface.
type AuditEntry struct {
	ID         int64
	Time       time.Time
	Username   string
	RemoteAddr string
	Action     string
	Details    string
}

// AddAudit appends an audit entry.
func (q Queries) AddAudit(ctx context.Context, entry AuditEntry) error {
	_, err := q.q.ExecContext(ctx,
		"INSERT INTO audit_log (ts, username, remote_addr, action, details) VALUES (?, ?, ?, ?, ?)",
		unixTime(entry.Time), entry.Username, entry.RemoteAddr, entry.Action, entry.Details)
	return wrap("add audit entry", err)
}

// LastAuditOf returns the time of the newest audit entry whose action starts
// with one of prefixes, or the zero time if there is none.
func (q Queries) LastAuditOf(ctx context.Context, prefixes []string) (time.Time, error) {
	var newest int64
	for _, prefix := range prefixes {
		var timestamp sql.NullInt64
		err := q.q.QueryRowContext(ctx,
			"SELECT MAX(ts) FROM audit_log WHERE substr(action, 1, ?) = ?", len(prefix), prefix).Scan(&timestamp)
		if err != nil {
			return time.Time{}, fmt.Errorf("last audit entry: %w", err)
		}
		if timestamp.Valid && timestamp.Int64 > newest {
			newest = timestamp.Int64
		}
	}
	if newest == 0 {
		return time.Time{}, nil
	}
	return fromUnix(newest), nil
}

// ListAudit returns audit entries older than beforeID (0 for newest), newest first.
func (q Queries) ListAudit(ctx context.Context, beforeID int64, limit int) ([]AuditEntry, error) {
	rows, err := q.q.QueryContext(ctx,
		`SELECT id, ts, username, remote_addr, action, details FROM audit_log
		 WHERE (? = 0 OR id < ?) ORDER BY id DESC LIMIT ?`, beforeID, beforeID, limit)
	if err != nil {
		return nil, fmt.Errorf("list audit: %w", err)
	}
	defer rows.Close()
	var entries []AuditEntry
	for rows.Next() {
		var entry AuditEntry
		var timestamp int64
		if err := rows.Scan(&entry.ID, &timestamp, &entry.Username, &entry.RemoteAddr, &entry.Action, &entry.Details); err != nil {
			return nil, fmt.Errorf("scan audit entry: %w", err)
		}
		entry.Time = fromUnix(timestamp)
		entries = append(entries, entry)
	}
	return entries, rows.Err()
}
