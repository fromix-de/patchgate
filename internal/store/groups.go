package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Group is a named set of clients.
type Group struct {
	ID          int64
	Name        string
	Description string
	MemberCount int
	CreatedAt   time.Time
	TLSBump     bool // decrypt TLS connections of all members
}

const groupSelect = `SELECT g.id, g.name, g.description, g.created_at, g.tls_bump,
	(SELECT COUNT(*) FROM client_groups cg WHERE cg.group_id = g.id)
	FROM groups g`

func scanGroup(row interface{ Scan(...any) error }) (Group, error) {
	var group Group
	var created int64
	if err := row.Scan(&group.ID, &group.Name, &group.Description, &created, &group.TLSBump, &group.MemberCount); err != nil {
		return Group{}, err
	}
	group.CreatedAt = fromUnix(created)
	return group, nil
}

func collectGroups(rows *sql.Rows, err error) ([]Group, error) {
	if err != nil {
		return nil, fmt.Errorf("list groups: %w", err)
	}
	defer rows.Close()
	var groups []Group
	for rows.Next() {
		group, err := scanGroup(rows)
		if err != nil {
			return nil, fmt.Errorf("scan group: %w", err)
		}
		groups = append(groups, group)
	}
	return groups, rows.Err()
}

// ListGroups returns all groups ordered by name.
func (q Queries) ListGroups(ctx context.Context) ([]Group, error) {
	return collectGroups(q.q.QueryContext(ctx, groupSelect+" ORDER BY g.name"))
}

// GroupsOfClient returns the groups a client belongs to.
func (q Queries) GroupsOfClient(ctx context.Context, clientID int64) ([]Group, error) {
	return collectGroups(q.q.QueryContext(ctx,
		groupSelect+" JOIN client_groups m ON m.group_id = g.id WHERE m.client_id = ? ORDER BY g.name", clientID))
}

// GroupByID returns one group.
func (q Queries) GroupByID(ctx context.Context, id int64) (Group, error) {
	group, err := scanGroup(q.q.QueryRowContext(ctx, groupSelect+" WHERE g.id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return Group{}, ErrNotFound
	}
	if err != nil {
		return Group{}, fmt.Errorf("get group: %w", err)
	}
	return group, nil
}

// CreateGroup inserts a group.
func (q Queries) CreateGroup(ctx context.Context, name, description string, now time.Time) (int64, error) {
	id, err := insertID(q.q.ExecContext(ctx,
		"INSERT INTO groups (name, description, created_at) VALUES (?, ?, ?)", name, description, unixTime(now)))
	return id, wrap("create group", err)
}

// UpdateGroup changes name and description of a group.
func (q Queries) UpdateGroup(ctx context.Context, id int64, name, description string) error {
	result, err := q.q.ExecContext(ctx, "UPDATE groups SET name = ?, description = ? WHERE id = ?", name, description, id)
	if err != nil && isUniqueViolation(err) {
		return ErrConflict
	}
	return wrap("update group", affectedOne(result, err))
}

// DeleteGroup removes a group, its memberships, rules and assignments.
func (q Queries) DeleteGroup(ctx context.Context, id int64) error {
	return wrap("delete group", affectedOne(q.q.ExecContext(ctx, "DELETE FROM groups WHERE id = ?", id)))
}

// GroupMembers returns the clients of a group.
func (q Queries) GroupMembers(ctx context.Context, groupID int64) ([]Client, error) {
	rows, err := q.q.QueryContext(ctx,
		"SELECT c.id, c.address, c.alias, c.ptr, c.ptr_expires_at, c.created_at, c.last_seen_at, c.tls_mode "+
			"FROM clients c JOIN client_groups m ON m.client_id = c.id WHERE m.group_id = ? ORDER BY c.address", groupID)
	if err != nil {
		return nil, fmt.Errorf("list members: %w", err)
	}
	defer rows.Close()
	var clients []Client
	for rows.Next() {
		client, err := scanClient(rows)
		if err != nil {
			return nil, fmt.Errorf("scan member: %w", err)
		}
		clients = append(clients, client)
	}
	return clients, rows.Err()
}

// AddMember adds a client to a group. Adding an existing member is a no-op.
func (q Queries) AddMember(ctx context.Context, groupID, clientID int64) error {
	_, err := q.q.ExecContext(ctx,
		"INSERT INTO client_groups (client_id, group_id) VALUES (?, ?) ON CONFLICT DO NOTHING", clientID, groupID)
	return wrap("add member", err)
}

// RemoveMember removes a client from a group.
func (q Queries) RemoveMember(ctx context.Context, groupID, clientID int64) error {
	return wrap("remove member", affectedOne(q.q.ExecContext(ctx,
		"DELETE FROM client_groups WHERE client_id = ? AND group_id = ?", clientID, groupID)))
}

// SetClientGroups replaces the group memberships of a client.
func (q Queries) SetClientGroups(ctx context.Context, clientID int64, groupIDs []int64) error {
	if _, err := q.q.ExecContext(ctx, "DELETE FROM client_groups WHERE client_id = ?", clientID); err != nil {
		return fmt.Errorf("clear memberships: %w", err)
	}
	for _, groupID := range groupIDs {
		if err := q.AddMember(ctx, groupID, clientID); err != nil {
			return err
		}
	}
	return nil
}
