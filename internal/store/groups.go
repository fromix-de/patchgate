package store

import (
	"context"
	"database/sql"

	core "github.com/fromix-de/libgate/store"
)

// GroupBase holds the product independent values of a group.
type GroupBase = core.Group

// Group is a named set of clients.
type Group struct {
	GroupBase
	TLSBump bool // decrypt TLS connections of all members
}

const groupSelect = `SELECT g.id, g.name, g.description, g.created_at, g.tls_bump,
	(SELECT COUNT(*) FROM client_groups cg WHERE cg.group_id = g.id)
	FROM groups g`

func scanGroup(row core.Row) (Group, error) {
	var group Group
	var created int64
	if err := row.Scan(&group.ID, &group.Name, &group.Description, &created, &group.TLSBump, &group.MemberCount); err != nil {
		return Group{}, err
	}
	group.CreatedAt = core.FromUnix(created)
	return group, nil
}

func collectGroups(rows *sql.Rows, err error) ([]Group, error) {
	return core.List("groups", scanGroup, rows, err)
}

// ListGroups returns all groups ordered by name.
func (q Queries) ListGroups(ctx context.Context) ([]Group, error) {
	return collectGroups(q.q.QueryContext(ctx, groupSelect+" ORDER BY g.name"))
}

// GroupByID returns one group.
func (q Queries) GroupByID(ctx context.Context, id int64) (Group, error) {
	return core.Get("group", scanGroup, q.q.QueryRowContext(ctx, groupSelect+" WHERE g.id = ?", id))
}

// GroupMembers returns the clients of a group.
func (q Queries) GroupMembers(ctx context.Context, groupID int64) ([]Client, error) {
	rows, err := q.q.QueryContext(ctx,
		"SELECT c.id, c.address, c.alias, c.ptr, c.ptr_expires_at, c.created_at, c.last_seen_at, c.tls_mode "+
			"FROM clients c JOIN client_groups m ON m.client_id = c.id WHERE m.group_id = ? ORDER BY c.address", groupID)
	return core.List("members", scanClient, rows, err)
}
