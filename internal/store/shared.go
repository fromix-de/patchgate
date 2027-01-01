package store

import (
	"context"
	"fmt"
	"time"

	"github.com/fromix-de/libgate/sharedstate"
	core "github.com/fromix-de/libgate/store"
)

// ClearShared removes the approvals, their targets' settings and the lists
// the nodes of a pair share, before the state of the partner is stored.
// Hosts, groups, presets and users stay, so that they keep their ids.
// Acknowledged anomalies stay as well: they depend on the requests this
// node has seen.
func (q Queries) ClearShared(ctx context.Context) error {
	for _, statement := range []string{
		"DELETE FROM rules", "DELETE FROM preset_assignments", "DELETE FROM ignored", "DELETE FROM tls_exceptions",
		"DELETE FROM ports", "DELETE FROM client_groups", "UPDATE clients SET alias = '', tls_mode = 'inherit'",
		sharedstate.ClearNetworks, sharedstate.ClearReactions,
	} {
		if _, err := q.q.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("clear shared state: %w", err)
		}
	}
	return nil
}

// AddAssignment assigns a preset to a target and leaves its other
// assignments alone.
func (q Queries) AddAssignment(ctx context.Context, target Target, presetID int64, createdBy string, now time.Time) error {
	if !target.Valid() {
		return ErrInvalidTarget
	}
	clientID, groupID := target.columns()
	_, err := q.q.ExecContext(ctx,
		"INSERT INTO preset_assignments (preset_id, client_id, group_id, created_by, created_at) VALUES (?, ?, ?, ?, ?)",
		presetID, clientID, groupID, createdBy, core.UnixTime(now))
	return core.Wrap("assign preset", err)
}
