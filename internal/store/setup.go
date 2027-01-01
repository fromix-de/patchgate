package store

import (
	"context"

	core "github.com/fromix-de/libgate/store"
)

// SetupFacts are the states of the store that the commissioning checks.
type SetupFacts struct {
	// Clients is the number of known hosts; a host becomes known with its
	// first request through the proxy.
	Clients int
	// Logged is set when the log holds at least one request.
	Logged bool
	// AssignedGroups counts the groups with at least one allow list.
	AssignedGroups int
}

// SetupFacts reads the states of the store that the commissioning checks.
func (q Queries) SetupFacts(ctx context.Context) (SetupFacts, error) {
	var f SetupFacts
	err := q.q.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM clients),
		EXISTS (SELECT 1 FROM log_entries),
		(SELECT COUNT(DISTINCT group_id) FROM preset_assignments WHERE group_id IS NOT NULL)`).Scan(&f.Clients, &f.Logged, &f.AssignedGroups)
	return f, core.Wrap("read setup facts", err)
}

// Traffic reports whether any request has reached the proxy.
func (f SetupFacts) Traffic() bool { return f.Clients > 0 || f.Logged }
