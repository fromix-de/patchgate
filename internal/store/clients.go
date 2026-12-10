package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Client is a host that uses the proxy.
type Client struct {
	ID           int64
	Address      string
	Alias        string
	PTR          string
	PTRExpiresAt time.Time
	CreatedAt    time.Time
	LastSeenAt   time.Time
	TLSMode      TLSMode // decrypt TLS connections of this client
}

// TLSMode is the TLS inspection setting of a client.
type TLSMode string

// TLS modes of a client.
const (
	// TLSInherit decrypts when one of the client's groups decrypts.
	TLSInherit TLSMode = "inherit"
	// TLSBump always decrypts, apart from global exceptions, tunnel ports and
	// "never decrypt" presets.
	TLSBump TLSMode = "bump"
	// TLSSplice never decrypts, even when a group does. HTTPS URL and prefix
	// rules still force decryption, because they can not be checked otherwise.
	TLSSplice TLSMode = "splice"
)

// TLSModes lists all client TLS modes in display order.
var TLSModes = []TLSMode{TLSInherit, TLSBump, TLSSplice}

// ParseTLSMode converts a form value into a TLSMode.
func ParseTLSMode(value string) (TLSMode, bool) {
	for _, mode := range TLSModes {
		if string(mode) == value {
			return mode, true
		}
	}
	return "", false
}

// DisplayName returns the alias, the PTR name or the address, whichever is
// available first.
func (c Client) DisplayName() string {
	switch {
	case c.Alias != "":
		return c.Alias
	case c.PTR != "":
		return c.PTR
	default:
		return c.Address
	}
}

// ClientSeen is returned by TouchClient for log ingestion.
type ClientSeen struct {
	ID           int64
	Alias        string
	PTR          string
	PTRExpiresAt time.Time
}

const clientColumns = "id, address, alias, ptr, ptr_expires_at, created_at, last_seen_at, tls_mode"

func scanClient(row interface{ Scan(...any) error }) (Client, error) {
	var client Client
	var ptrExpires, created, lastSeen int64
	if err := row.Scan(&client.ID, &client.Address, &client.Alias, &client.PTR, &ptrExpires, &created, &lastSeen, &client.TLSMode); err != nil {
		return Client{}, err
	}
	client.PTRExpiresAt = fromUnix(ptrExpires)
	client.CreatedAt = fromUnix(created)
	client.LastSeenAt = fromUnix(lastSeen)
	return client, nil
}

// ListClients returns all clients ordered by address.
func (q Queries) ListClients(ctx context.Context) ([]Client, error) {
	rows, err := q.q.QueryContext(ctx, "SELECT "+clientColumns+" FROM clients ORDER BY address")
	if err != nil {
		return nil, fmt.Errorf("list clients: %w", err)
	}
	defer rows.Close()
	var clients []Client
	for rows.Next() {
		client, err := scanClient(rows)
		if err != nil {
			return nil, fmt.Errorf("scan client: %w", err)
		}
		clients = append(clients, client)
	}
	return clients, rows.Err()
}

// ClientByID returns one client.
func (q Queries) ClientByID(ctx context.Context, id int64) (Client, error) {
	client, err := scanClient(q.q.QueryRowContext(ctx, "SELECT "+clientColumns+" FROM clients WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return Client{}, ErrNotFound
	}
	if err != nil {
		return Client{}, fmt.Errorf("get client: %w", err)
	}
	return client, nil
}

// ClientByAddress returns the client with the given canonical address.
func (q Queries) ClientByAddress(ctx context.Context, address string) (Client, error) {
	client, err := scanClient(q.q.QueryRowContext(ctx, "SELECT "+clientColumns+" FROM clients WHERE address = ?", address))
	if errors.Is(err, sql.ErrNoRows) {
		return Client{}, ErrNotFound
	}
	if err != nil {
		return Client{}, fmt.Errorf("get client: %w", err)
	}
	return client, nil
}

// CreateClient inserts a client with a canonical address.
func (q Queries) CreateClient(ctx context.Context, address, alias string, now time.Time) (int64, error) {
	id, err := insertID(q.q.ExecContext(ctx,
		"INSERT INTO clients (address, alias, created_at) VALUES (?, ?, ?)", address, alias, unixTime(now)))
	return id, wrap("create client", err)
}

// TouchClient records that address was seen. When create is true unknown
// addresses are inserted; otherwise ErrNotFound is returned for them.
func (q Queries) TouchClient(ctx context.Context, address string, seen time.Time, create bool) (ClientSeen, error) {
	var row *sql.Row
	if create {
		row = q.q.QueryRowContext(ctx,
			`INSERT INTO clients (address, created_at, last_seen_at) VALUES (?, ?, ?)
			 ON CONFLICT (address) DO UPDATE SET last_seen_at = MAX(last_seen_at, excluded.last_seen_at)
			 RETURNING id, alias, ptr, ptr_expires_at`,
			address, unixTime(seen), unixTime(seen))
	} else {
		row = q.q.QueryRowContext(ctx,
			`UPDATE clients SET last_seen_at = MAX(last_seen_at, ?) WHERE address = ?
			 RETURNING id, alias, ptr, ptr_expires_at`,
			unixTime(seen), address)
	}
	var result ClientSeen
	var expires int64
	err := row.Scan(&result.ID, &result.Alias, &result.PTR, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return ClientSeen{}, ErrNotFound
	}
	if err != nil {
		return ClientSeen{}, fmt.Errorf("touch client: %w", err)
	}
	result.PTRExpiresAt = fromUnix(expires)
	return result, nil
}

// SetClientAlias changes the alias of a client.
func (q Queries) SetClientAlias(ctx context.Context, id int64, alias string) error {
	return wrap("set alias", affectedOne(q.q.ExecContext(ctx, "UPDATE clients SET alias = ? WHERE id = ?", alias, id)))
}

// SetClientPTR stores the result of a reverse lookup.
func (q Queries) SetClientPTR(ctx context.Context, id int64, ptr string, expires time.Time) error {
	return wrap("set ptr", affectedOne(q.q.ExecContext(ctx,
		"UPDATE clients SET ptr = ?, ptr_expires_at = ? WHERE id = ?", ptr, unixTime(expires), id)))
}

// DeferClientPTR postpones the next reverse lookup without changing the
// stored name (used after resolver errors).
func (q Queries) DeferClientPTR(ctx context.Context, id int64, next time.Time) error {
	return wrap("defer ptr", affectedOne(q.q.ExecContext(ctx,
		"UPDATE clients SET ptr_expires_at = ? WHERE id = ?", unixTime(next), id)))
}

// DeleteClient removes a client together with its rules and assignments.
func (q Queries) DeleteClient(ctx context.Context, id int64) error {
	return wrap("delete client", affectedOne(q.q.ExecContext(ctx, "DELETE FROM clients WHERE id = ?", id)))
}
