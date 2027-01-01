// Package store persists the state of patchGate in SQLite, on top of the
// tables of the libgate store. Every statement uses bound parameters; no SQL
// text is ever assembled from input values.
package store

import (
	"context"
	"embed"
	"errors"
	"time"

	core "github.com/fromix-de/libgate/store"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

// Errors and types of the core store that are part of this package's API.
var (
	ErrNotFound = core.ErrNotFound
	ErrConflict = core.ErrConflict
)

type (
	ClientSeen = core.ClientSeen
	// HourCount and StatsCount are the figures of the statistics page.
	HourCount       = core.HourCount
	StatsCount      = core.StatsCount
	AnomalyReaction = core.AnomalyReaction
)

const (
	RoleAdmin = core.RoleAdmin
)

// ErrInvalidTLSMode is returned for an unknown client TLS mode.
var ErrInvalidTLSMode = errors.New("invalid tls mode")

// Store is the core store with the queries of patchGate.
type Store = core.Product[Queries]

// Queries adds the statements of patchGate to those of the core. They run
// directly on the database or inside a transaction, depending on how the
// value was obtained.
type Queries struct {
	core.Queries
	q core.Querier
}

// Extend adds the statements of patchGate to core queries, for code shared by
// all products that hands over its transaction.
func Extend(q core.Queries) Queries { return Queries{Queries: q, q: q.Conn()} }

// Open opens (and if necessary creates and migrates) the database at path.
func Open(ctx context.Context, path string, busyTimeout time.Duration) (*Store, error) {
	return core.OpenProduct(ctx, path, busyTimeout, migrationFiles, Extend)
}
