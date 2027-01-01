package store

import (
	"context"
	"errors"
	"time"

	"github.com/fromix-de/patchgate/internal/rule"

	core "github.com/fromix-de/libgate/store"
)

// Port is one entry of the port table: an allowed destination port and the
// protocol expected on it.
type Port struct {
	Port     int
	Protocol string
	Note     string
}

const metaPortsSeeded = "ports.seeded"

// ListPorts returns the port table ordered by port.
func (q Queries) ListPorts(ctx context.Context) ([]Port, error) {
	rows, err := q.q.QueryContext(ctx, "SELECT port, protocol, note FROM ports ORDER BY port")
	return core.List("ports", func(r core.Row) (Port, error) {
		var port Port
		err := r.Scan(&port.Port, &port.Protocol, &port.Note)
		return port, err
	}, rows, err)
}

// PutPort adds a port or changes its protocol and note.
func (q Queries) PutPort(ctx context.Context, port Port) error {
	if port.Port < 1 || port.Port > 65535 || !rule.ValidProtocol(port.Protocol) {
		return rule.ErrInvalidOverride
	}
	_, err := q.q.ExecContext(ctx,
		`INSERT INTO ports (port, protocol, note) VALUES (?, ?, ?)
		 ON CONFLICT (port) DO UPDATE SET protocol = excluded.protocol, note = excluded.note`,
		port.Port, port.Protocol, port.Note)
	return core.Wrap("put port", err)
}

// DeletePort removes a port from the table.
func (q Queries) DeletePort(ctx context.Context, port int) error {
	return core.Wrap("delete port", core.AffectedOne(q.q.ExecContext(ctx, "DELETE FROM ports WHERE port = ?", port)))
}

// SeedPortsOnce fills the port table with seed the first time it is called
// for a database. Later calls do nothing, so ports deleted in the UI do not
// come back. It must run in a transaction.
func (q Queries) SeedPortsOnce(ctx context.Context, seed []Port) error {
	if _, err := q.GetMeta(ctx, metaPortsSeeded); err == nil {
		return nil
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	for _, port := range seed {
		if err := q.PutPort(ctx, port); err != nil {
			return err
		}
	}
	return q.SetMeta(ctx, metaPortsSeeded, "1")
}

// TLSException is a destination that is never decrypted.
type TLSException struct {
	ID        int64
	Kind      rule.Kind
	Value     string
	Note      string
	CreatedBy string
	CreatedAt time.Time
}

// ListTLSExceptions returns all exceptions ordered by value.
func (q Queries) ListTLSExceptions(ctx context.Context) ([]TLSException, error) {
	rows, err := q.q.QueryContext(ctx,
		"SELECT id, kind, value, note, created_by, created_at FROM tls_exceptions ORDER BY value, kind")
	return core.List("tls exceptions", func(r core.Row) (TLSException, error) {
		var exception TLSException
		var created int64
		err := r.Scan(&exception.ID, &exception.Kind, &exception.Value, &exception.Note,
			&exception.CreatedBy, &created)
		exception.CreatedAt = core.FromUnix(created)
		return exception, err
	}, rows, err)
}

// AddTLSException stores an already normalised domain or wildcard.
func (q Queries) AddTLSException(ctx context.Context, kind rule.Kind, value, note, createdBy string, now time.Time) (int64, error) {
	if !kind.IsDomainKind() {
		return 0, rule.ErrUnknownKind
	}
	id, err := core.InsertID(q.q.ExecContext(ctx,
		"INSERT INTO tls_exceptions (kind, value, note, created_by, created_at) VALUES (?, ?, ?, ?, ?)",
		kind, value, note, createdBy, core.UnixTime(now)))
	return id, core.Wrap("add tls exception", err)
}

// DeleteTLSException removes an exception.
func (q Queries) DeleteTLSException(ctx context.Context, id int64) error {
	return core.Wrap("delete tls exception", core.AffectedOne(q.q.ExecContext(ctx, "DELETE FROM tls_exceptions WHERE id = ?", id)))
}

// SetClientTLSMode sets the TLS inspection mode of a client.
func (q Queries) SetClientTLSMode(ctx context.Context, id int64, mode TLSMode) error {
	if _, ok := ParseTLSMode(string(mode)); !ok {
		return ErrInvalidTLSMode
	}
	return core.Wrap("set client tls", core.AffectedOne(q.q.ExecContext(ctx, "UPDATE clients SET tls_mode = ? WHERE id = ?", mode, id)))
}

// SetGroupTLSBump switches decryption for all members of a group on or off.
func (q Queries) SetGroupTLSBump(ctx context.Context, id int64, bump bool) error {
	return core.Wrap("set group tls", core.AffectedOne(q.q.ExecContext(ctx, "UPDATE groups SET tls_bump = ? WHERE id = ?", bump, id)))
}

// SetPresetTLSMode sets how connections to a preset's destinations are
// handled: inherit, bump (always decrypt) or splice (never decrypt).
func (q Queries) SetPresetTLSMode(ctx context.Context, id int64, mode TLSMode) error {
	if _, ok := ParseTLSMode(string(mode)); !ok {
		return ErrInvalidTLSMode
	}
	return core.Wrap("set preset tls", core.AffectedOne(q.q.ExecContext(ctx, "UPDATE presets SET tls_mode = ? WHERE id = ?", mode, id)))
}
