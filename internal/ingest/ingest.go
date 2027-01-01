// Package ingest stores the entries of the Squid access log, maintains the
// client list and publishes live updates.
package ingest

import (
	"context"
	"log/slog"
	"time"

	"github.com/fromix-de/libgate/dnsptr"
	"github.com/fromix-de/libgate/events"
	core "github.com/fromix-de/libgate/ingest"
	"github.com/fromix-de/patchgate/internal/config"
	"github.com/fromix-de/patchgate/internal/squidlog"
	"github.com/fromix-de/patchgate/internal/store"
)

// View is a stored log entry enriched with client information.
type View struct {
	store.LogEntry
	ClientID   int64
	ClientName string
}

// New returns the access log of cfg. autoCreate is read for every entry, so
// that the setting can be changed at runtime.
func New(cfg config.Config, db *store.Store, broker *events.Broker[[]View], ptr *dnsptr.Worker, autoCreate func() bool,
	logger *slog.Logger) *core.Log[store.Queries, store.LogEntry, View] {
	return &core.Log[store.Queries, store.LogEntry, View]{
		Path: cfg.Squid.AccessLog, Key: "access_log", Settings: cfg.Logs, Store: db, Parse: squidlog.Parse,
		// A connection without a request does not create a client.
		Origin: func(entry store.LogEntry) (string, time.Time, bool) {
			return entry.ClientIP, entry.Time, !entry.WithoutRequest() && autoCreate()
		},
		Save: save, Broker: broker, PTR: ptr, Logger: logger}
}

func save(ctx context.Context, q store.Queries, entries []store.LogEntry, clients map[string]store.ClientSeen) ([]View, error) {
	views := make([]View, len(entries))
	for i, entry := range entries {
		var err error
		if entry.ID, err = q.InsertLogEntry(ctx, entry); err != nil {
			return nil, err
		}
		client := clients[entry.ClientIP]
		views[i] = View{LogEntry: entry, ClientID: client.ID, ClientName: client.DisplayName(entry.ClientIP)}
	}
	return views, q.AddStats(ctx, entries)
}
