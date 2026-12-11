package store

import (
	"context"
	"fmt"
	"time"
)

// System event kinds. They are also the keys of the notification events
// (notify.event.<kind>).
const (
	EventSquidConfig  = "squid_config"  // Squid rejected or did not load a configuration
	EventSquidRestart = "squid_restart" // restarting Squid failed
	EventTLSInactive  = "tls_inactive"  // TLS inspection is switched on but not in effect
	EventCertHelper   = "cert_helper"   // the certificate helper did not answer
	EventCertExpiry   = "certificate"   // the TLS certificate expires soon
	EventBackup       = "backup"        // the nightly backup failed
)

// Details of EventTLSInactive: why TLS inspection is not in effect.
const (
	TLSInactiveAddress     = "address"     // the proxy address has no IP address
	TLSInactiveCertificate = "certificate" // the certificate of the selected mode is not usable
)

// SystemEvent is a system event summed up over a period.
type SystemEvent struct {
	Kind    string
	Detail  string
	FirstAt time.Time
	LastAt  time.Time
	Count   int
}

// RecordSystemEvent stores an occurrence of an event. Occurrences with the
// same kind and detail within one hour share a row.
func (q Queries) RecordSystemEvent(ctx context.Context, kind, detail string, at time.Time) error {
	hour := at.Truncate(time.Hour)
	_, err := q.q.ExecContext(ctx, `INSERT INTO system_events (kind, detail, hour, first_at, last_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (kind, detail, hour) DO UPDATE SET last_at = excluded.last_at, count = count + 1`,
		kind, detail, unixTime(hour), unixTime(at), unixTime(at))
	if err != nil {
		return fmt.Errorf("record system event %s: %w", kind, err)
	}
	return nil
}

// SystemEvents returns the events that occurred in [since, until), summed
// up per kind and detail and ordered by their first occurrence.
func (q Queries) SystemEvents(ctx context.Context, since, until time.Time) ([]SystemEvent, error) {
	rows, err := q.q.QueryContext(ctx, `SELECT kind, detail, MIN(first_at), MAX(last_at), SUM(count)
		FROM system_events WHERE last_at >= ? AND first_at < ?
		GROUP BY kind, detail ORDER BY MIN(first_at), kind, detail`, unixTime(since), unixTime(until))
	if err != nil {
		return nil, fmt.Errorf("list system events: %w", err)
	}
	defer rows.Close()
	var events []SystemEvent
	for rows.Next() {
		var event SystemEvent
		var first, last int64
		if err := rows.Scan(&event.Kind, &event.Detail, &first, &last, &event.Count); err != nil {
			return nil, fmt.Errorf("scan system event: %w", err)
		}
		event.FirstAt, event.LastAt = fromUnix(first), fromUnix(last)
		events = append(events, event)
	}
	return events, rows.Err()
}

// DeleteSystemEventsBefore removes events whose last occurrence is older
// than before.
func (q Queries) DeleteSystemEventsBefore(ctx context.Context, before time.Time) (int64, error) {
	result, err := q.q.ExecContext(ctx, "DELETE FROM system_events WHERE last_at < ?", unixTime(before))
	if err != nil {
		return 0, fmt.Errorf("delete system events: %w", err)
	}
	return result.RowsAffected()
}
