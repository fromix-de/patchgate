package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/fromix-de/patchgate/internal/rule"
)

// ErrInvalidTarget is returned when a target names neither or both a client
// and a group.
var ErrInvalidTarget = errors.New("target must be exactly one client or one group")

// Target identifies the client or the group a rule applies to.
type Target struct {
	ClientID int64
	GroupID  int64
}

// ClientTarget returns a target for one client.
func ClientTarget(id int64) Target { return Target{ClientID: id} }

// GroupTarget returns a target for one group.
func GroupTarget(id int64) Target { return Target{GroupID: id} }

// Valid reports whether exactly one of client and group is set.
func (t Target) Valid() bool {
	return (t.ClientID > 0) != (t.GroupID > 0)
}

// IsGroup reports whether the target is a group.
func (t Target) IsGroup() bool { return t.GroupID > 0 }

func (t Target) columns() (sql.NullInt64, sql.NullInt64) {
	return sql.NullInt64{Int64: t.ClientID, Valid: t.ClientID > 0},
		sql.NullInt64{Int64: t.GroupID, Valid: t.GroupID > 0}
}

// TargetInfo describes a target for display.
type TargetInfo struct {
	Target
	Name string
}

// Rule is a single whitelist entry for a client or group.
type Rule struct {
	ID        int64
	Target    TargetInfo
	Kind      rule.Kind
	Value     string
	Override  rule.Override // optional port/protocol for domain kinds
	TLSBump   bool          // decrypt connections to the destination
	ExpiresAt time.Time     // zero means permanent
	CreatedBy string
	CreatedAt time.Time
}

// Permanent reports whether the rule never expires.
func (r Rule) Permanent() bool { return r.ExpiresAt.IsZero() }

// Assignment links a preset to a client or group.
type Assignment struct {
	ID         int64
	PresetID   int64
	PresetName string
	Target     TargetInfo
	CreatedBy  string
	CreatedAt  time.Time
}

// RuleFilter restricts rule and assignment listings. Zero values match all.
type RuleFilter struct {
	ClientID int64
	GroupID  int64
	Search   string
}

const targetNameSQL = `COALESCE(NULLIF(c.alias, ''), NULLIF(c.ptr, ''), c.address, g.name, '')`

// ListRules returns active rules matching filter, newest first.
func (q Queries) ListRules(ctx context.Context, filter RuleFilter, now time.Time) ([]Rule, error) {
	search := strings.ToLower(strings.TrimSpace(filter.Search))
	rows, err := q.q.QueryContext(ctx, `SELECT r.id, COALESCE(r.client_id, 0), COALESCE(r.group_id, 0), `+targetNameSQL+`,
		r.kind, r.value, r.port, r.protocol, r.tls_bump, COALESCE(r.expires_at, 0), r.created_by, r.created_at
		FROM rules r
		LEFT JOIN clients c ON c.id = r.client_id
		LEFT JOIN groups g ON g.id = r.group_id
		WHERE (r.expires_at IS NULL OR r.expires_at > ?)
		  AND (? = 0 OR r.client_id = ?)
		  AND (? = 0 OR r.group_id = ?)
		  AND (? = '' OR instr(lower(r.value), ?) > 0)
		ORDER BY r.created_at DESC, r.id DESC`,
		unixTime(now), filter.ClientID, filter.ClientID, filter.GroupID, filter.GroupID, search, search)
	if err != nil {
		return nil, fmt.Errorf("list rules: %w", err)
	}
	defer rows.Close()
	var rules []Rule
	for rows.Next() {
		var entry Rule
		var expires, created int64
		if err := rows.Scan(&entry.ID, &entry.Target.ClientID, &entry.Target.GroupID, &entry.Target.Name,
			&entry.Kind, &entry.Value, &entry.Override.Port, &entry.Override.Protocol, &entry.TLSBump, &expires, &entry.CreatedBy, &created); err != nil {
			return nil, fmt.Errorf("scan rule: %w", err)
		}
		entry.ExpiresAt = fromUnix(expires)
		entry.CreatedAt = fromUnix(created)
		rules = append(rules, entry)
	}
	return rules, rows.Err()
}

// RuleByID returns one rule.
func (q Queries) RuleByID(ctx context.Context, id int64) (Rule, error) {
	var entry Rule
	var expires, created int64
	err := q.q.QueryRowContext(ctx, `SELECT r.id, COALESCE(r.client_id, 0), COALESCE(r.group_id, 0), `+targetNameSQL+`,
		r.kind, r.value, r.port, r.protocol, r.tls_bump, COALESCE(r.expires_at, 0), r.created_by, r.created_at
		FROM rules r LEFT JOIN clients c ON c.id = r.client_id LEFT JOIN groups g ON g.id = r.group_id
		WHERE r.id = ?`, id).Scan(&entry.ID, &entry.Target.ClientID, &entry.Target.GroupID, &entry.Target.Name,
		&entry.Kind, &entry.Value, &entry.Override.Port, &entry.Override.Protocol, &entry.TLSBump, &expires, &entry.CreatedBy, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return Rule{}, ErrNotFound
	}
	if err != nil {
		return Rule{}, fmt.Errorf("get rule: %w", err)
	}
	entry.ExpiresAt = fromUnix(expires)
	entry.CreatedAt = fromUnix(created)
	return entry, nil
}

// PutRule stores an already normalised rule. An existing rule with the same
// target, kind, value and override is replaced so that its lifetime is
// updated.
func (q Queries) PutRule(ctx context.Context, target Target, kind rule.Kind, value string, override rule.Override,
	tlsBump bool, expiresAt time.Time, createdBy string, now time.Time) (int64, error) {
	if !target.Valid() {
		return 0, ErrInvalidTarget
	}
	if !override.Valid() || (!override.IsZero() && !kind.IsDomainKind()) {
		return 0, rule.ErrInvalidOverride
	}
	if tlsBump && !rule.CanForceBump(kind, override) {
		return 0, rule.ErrInvalidTLSBump
	}
	clientID, groupID := target.columns()
	if _, err := q.q.ExecContext(ctx,
		`DELETE FROM rules WHERE client_id IS ? AND group_id IS ? AND kind = ? AND value = ? AND port = ? AND protocol = ?`,
		clientID, groupID, kind, value, override.Port, override.Protocol); err != nil {
		return 0, fmt.Errorf("replace rule: %w", err)
	}
	expires := sql.NullInt64{Int64: unixTime(expiresAt), Valid: !expiresAt.IsZero()}
	id, err := insertID(q.q.ExecContext(ctx,
		`INSERT INTO rules (client_id, group_id, kind, value, port, protocol, tls_bump, expires_at, created_by, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		clientID, groupID, kind, value, override.Port, override.Protocol, tlsBump, expires, createdBy, unixTime(now)))
	return id, wrap("create rule", err)
}

// DeleteRule removes a rule.
func (q Queries) DeleteRule(ctx context.Context, id int64) error {
	return wrap("delete rule", affectedOne(q.q.ExecContext(ctx, "DELETE FROM rules WHERE id = ?", id)))
}

// CountExpiredRules returns how many rules have expired at now.
func (q Queries) CountExpiredRules(ctx context.Context, now time.Time) (int, error) {
	var count int
	err := q.q.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM rules WHERE expires_at IS NOT NULL AND expires_at <= ?", unixTime(now)).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("count expired rules: %w", err)
	}
	return count, nil
}

// DeleteExpiredRules removes all rules that have expired at now.
func (q Queries) DeleteExpiredRules(ctx context.Context, now time.Time) (int64, error) {
	result, err := q.q.ExecContext(ctx,
		"DELETE FROM rules WHERE expires_at IS NOT NULL AND expires_at <= ?", unixTime(now))
	if err != nil {
		return 0, fmt.Errorf("delete expired rules: %w", err)
	}
	return result.RowsAffected()
}

// ListAssignments returns preset assignments matching filter.
func (q Queries) ListAssignments(ctx context.Context, filter RuleFilter) ([]Assignment, error) {
	search := strings.ToLower(strings.TrimSpace(filter.Search))
	rows, err := q.q.QueryContext(ctx, `SELECT a.id, a.preset_id, p.name, COALESCE(a.client_id, 0), COALESCE(a.group_id, 0),
		`+targetNameSQL+`, a.created_by, a.created_at
		FROM preset_assignments a
		JOIN presets p ON p.id = a.preset_id
		LEFT JOIN clients c ON c.id = a.client_id
		LEFT JOIN groups g ON g.id = a.group_id
		WHERE (? = 0 OR a.client_id = ?)
		  AND (? = 0 OR a.group_id = ?)
		  AND (? = '' OR instr(lower(p.name), ?) > 0)
		ORDER BY p.name, a.id`,
		filter.ClientID, filter.ClientID, filter.GroupID, filter.GroupID, search, search)
	if err != nil {
		return nil, fmt.Errorf("list assignments: %w", err)
	}
	defer rows.Close()
	var assignments []Assignment
	for rows.Next() {
		var entry Assignment
		var created int64
		if err := rows.Scan(&entry.ID, &entry.PresetID, &entry.PresetName, &entry.Target.ClientID,
			&entry.Target.GroupID, &entry.Target.Name, &entry.CreatedBy, &created); err != nil {
			return nil, fmt.Errorf("scan assignment: %w", err)
		}
		entry.CreatedAt = fromUnix(created)
		assignments = append(assignments, entry)
	}
	return assignments, rows.Err()
}

// AssignedPresetIDs returns the ids of presets assigned to target.
func (q Queries) AssignedPresetIDs(ctx context.Context, target Target) ([]int64, error) {
	clientID, groupID := target.columns()
	rows, err := q.q.QueryContext(ctx,
		"SELECT preset_id FROM preset_assignments WHERE client_id IS ? AND group_id IS ? ORDER BY preset_id",
		clientID, groupID)
	if err != nil {
		return nil, fmt.Errorf("list assigned presets: %w", err)
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan preset id: %w", err)
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// SetAssignments replaces all preset assignments of target.
func (q Queries) SetAssignments(ctx context.Context, target Target, presetIDs []int64, createdBy string, now time.Time) error {
	if !target.Valid() {
		return ErrInvalidTarget
	}
	clientID, groupID := target.columns()
	if _, err := q.q.ExecContext(ctx,
		"DELETE FROM preset_assignments WHERE client_id IS ? AND group_id IS ?", clientID, groupID); err != nil {
		return fmt.Errorf("clear assignments: %w", err)
	}
	for _, presetID := range presetIDs {
		if _, err := q.q.ExecContext(ctx,
			`INSERT INTO preset_assignments (preset_id, client_id, group_id, created_by, created_at)
			 VALUES (?, ?, ?, ?, ?)`, presetID, clientID, groupID, createdBy, unixTime(now)); err != nil {
			return fmt.Errorf("assign preset: %w", err)
		}
	}
	return nil
}

// DeleteAssignment removes one preset assignment.
func (q Queries) DeleteAssignment(ctx context.Context, id int64) error {
	return wrap("delete assignment", affectedOne(q.q.ExecContext(ctx, "DELETE FROM preset_assignments WHERE id = ?", id)))
}
