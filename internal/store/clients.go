package store

import (
	"context"

	core "github.com/fromix-de/libgate/store"
)

// Host holds the product independent values of a client.
type Host = core.Client

// Client is a host that uses the proxy.
type Client struct {
	Host
	TLSMode TLSMode // decrypt TLS connections of this client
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

const clientColumns = "id, address, alias, ptr, ptr_expires_at, created_at, last_seen_at, tls_mode"

func scanClient(row core.Row) (Client, error) {
	var client Client
	var ptrExpires, created, lastSeen int64
	if err := row.Scan(&client.ID, &client.Address, &client.Alias, &client.PTR, &ptrExpires, &created, &lastSeen, &client.TLSMode); err != nil {
		return Client{}, err
	}
	client.PTRExpiresAt = core.FromUnix(ptrExpires)
	client.CreatedAt = core.FromUnix(created)
	client.LastSeenAt = core.FromUnix(lastSeen)
	return client, nil
}

// ListClients returns all clients ordered by address.
func (q Queries) ListClients(ctx context.Context) ([]Client, error) {
	rows, err := q.q.QueryContext(ctx, "SELECT "+clientColumns+" FROM clients ORDER BY address")
	return core.List("clients", scanClient, rows, err)
}

// ClientByID returns one client.
func (q Queries) ClientByID(ctx context.Context, id int64) (Client, error) {
	return core.Get("client", scanClient, q.q.QueryRowContext(ctx, "SELECT "+clientColumns+" FROM clients WHERE id = ?", id))
}

// ClientByAddress returns the client with the given canonical address.
func (q Queries) ClientByAddress(ctx context.Context, address string) (Client, error) {
	return core.Get("client", scanClient, q.q.QueryRowContext(ctx, "SELECT "+clientColumns+" FROM clients WHERE address = ?", address))
}
