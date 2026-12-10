// Package ingest reads the Squid access log, stores the entries, maintains
// the client list and publishes live updates.
package ingest

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"github.com/fromix-de/patchgate/internal/events"
	"github.com/fromix-de/patchgate/internal/logtail"
	"github.com/fromix-de/patchgate/internal/squidlog"
	"github.com/fromix-de/patchgate/internal/store"
)

const (
	metaFileID = "access_log.file_id"
	metaOffset = "access_log.offset"
)

// View is a stored log entry enriched with client information.
type View struct {
	store.LogEntry
	ClientID   int64
	ClientName string
}

// Settings configures an Ingester.
type Settings struct {
	// AutoCreateClients is read for every batch, so that the setting can be
	// changed at runtime.
	AutoCreateClients func() bool
	BatchSize         int
	BatchInterval     time.Duration
	StartAtEnd        bool
}

// Ingester connects the tailer with the database.
type Ingester struct {
	store    *store.Store
	tailer   *logtail.Tailer
	broker   *events.Broker[[]View]
	ptr      *PTRWorker
	observer func(context.Context, []store.LogEntry)
	settings Settings
	logger   *slog.Logger
}

// New creates an Ingester. observer receives every stored batch.
func New(db *store.Store, tailer *logtail.Tailer, broker *events.Broker[[]View], ptr *PTRWorker,
	observer func(context.Context, []store.LogEntry), settings Settings, logger *slog.Logger) *Ingester {
	return &Ingester{store: db, tailer: tailer, broker: broker, ptr: ptr, observer: observer, settings: settings, logger: logger}
}

// Run ingests lines until ctx is cancelled.
func (i *Ingester) Run(ctx context.Context) error {
	start, err := i.loadPosition(ctx)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	lines := make(chan logtail.Line, i.settings.BatchSize)
	tailErr := make(chan error, 1)
	go func() {
		tailErr <- i.tailer.Run(ctx, start, i.settings.StartAtEnd, lines)
	}()
	ticker := time.NewTicker(i.settings.BatchInterval)
	defer ticker.Stop()
	var batch []logtail.Line
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-tailErr:
			return fmt.Errorf("tail access log: %w", err)
		case line := <-lines:
			batch = append(batch, line)
			if len(batch) < i.settings.BatchSize {
				continue
			}
		case <-ticker.C:
			if len(batch) == 0 {
				continue
			}
		}
		if err := i.flushWithRetry(ctx, batch); err != nil {
			return err
		}
		batch = batch[:0]
	}
}

// flushWithRetry keeps retrying a failed flush. While it retries no new
// lines are consumed, so the tailer is throttled instead of losing data.
func (i *Ingester) flushWithRetry(ctx context.Context, batch []logtail.Line) error {
	for {
		err := i.flush(ctx, batch)
		if err == nil {
			return nil
		}
		i.logger.Warn("storing access log entries failed, retrying", "error", err)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(i.settings.BatchInterval):
		}
	}
}

func (i *Ingester) flush(ctx context.Context, batch []logtail.Line) error {
	entries, malformed := parseLines(batch)
	if malformed > 0 {
		i.logger.Warn("skipped malformed access log lines", "count", malformed)
	}
	var views []View
	var lookups []View
	err := i.store.InTx(ctx, func(q store.Queries) error {
		var err error
		views, lookups, err = i.storeEntries(ctx, q, entries)
		if err != nil {
			return err
		}
		return savePosition(ctx, q, batch[len(batch)-1].Position)
	})
	if err != nil {
		return err
	}
	i.publish(ctx, views, lookups)
	return nil
}

func parseLines(batch []logtail.Line) ([]store.LogEntry, int) {
	entries := make([]store.LogEntry, 0, len(batch))
	malformed := 0
	for _, line := range batch {
		entry, err := squidlog.Parse(line.Text)
		if err != nil {
			malformed++
			continue
		}
		entries = append(entries, entry)
	}
	return entries, malformed
}

// storeEntries inserts entries and updates the clients. It returns the views
// to publish and the clients whose name must be (re)resolved.
func (i *Ingester) storeEntries(ctx context.Context, q store.Queries, entries []store.LogEntry) ([]View, []View, error) {
	clients, err := i.touchClients(ctx, q, entries)
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	views := make([]View, 0, len(entries))
	var lookups []View
	for _, entry := range entries {
		id, err := q.InsertLogEntry(ctx, entry)
		if err != nil {
			return nil, nil, err
		}
		entry.ID = id
		view := View{LogEntry: entry, ClientName: entry.ClientIP}
		if seen, known := clients[entry.ClientIP]; known {
			view.ClientID = seen.ID
			view.ClientName = store.Client{Address: entry.ClientIP, Alias: seen.Alias, PTR: seen.PTR}.DisplayName()
			if seen.PTRExpiresAt.Before(now) {
				lookups = append(lookups, view)
			}
		}
		views = append(views, view)
	}
	if err := q.AddStats(ctx, entries); err != nil {
		return nil, nil, err
	}
	return views, lookups, nil
}

func (i *Ingester) touchClients(ctx context.Context, q store.Queries, entries []store.LogEntry) (map[string]store.ClientSeen, error) {
	latest := map[string]time.Time{}
	for _, entry := range entries {
		if entry.Time.After(latest[entry.ClientIP]) {
			latest[entry.ClientIP] = entry.Time
		}
	}
	clients := make(map[string]store.ClientSeen, len(latest))
	for address, seen := range latest {
		client, err := q.TouchClient(ctx, address, seen, i.settings.AutoCreateClients())
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		clients[address] = client
	}
	return clients, nil
}

func (i *Ingester) publish(ctx context.Context, views, lookups []View) {
	if len(views) == 0 {
		return
	}
	queued := map[int64]struct{}{}
	for _, view := range lookups {
		if _, done := queued[view.ClientID]; !done {
			i.ptr.Enqueue(view.ClientID, view.ClientIP)
			queued[view.ClientID] = struct{}{}
		}
	}
	entries := make([]store.LogEntry, len(views))
	for index, view := range views {
		entries[index] = view.LogEntry
	}
	i.observer(ctx, entries)
	i.broker.Publish(views)
}

func (i *Ingester) loadPosition(ctx context.Context) (logtail.Position, error) {
	q := i.store.Q()
	fileID, err := readMetaUint(ctx, q, metaFileID)
	if err != nil {
		return logtail.Position{}, err
	}
	offset, err := readMetaUint(ctx, q, metaOffset)
	if err != nil {
		return logtail.Position{}, err
	}
	return logtail.Position{FileID: fileID, Offset: int64(offset)}, nil
}

func readMetaUint(ctx context.Context, q store.Queries, key string) (uint64, error) {
	value, err := q.GetMeta(ctx, key)
	if errors.Is(err, store.ErrNotFound) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	number, err := strconv.ParseUint(value, 10, 63)
	if err != nil {
		return 0, fmt.Errorf("invalid %s in database: %w", key, err)
	}
	return number, nil
}

func savePosition(ctx context.Context, q store.Queries, position logtail.Position) error {
	if err := q.SetMeta(ctx, metaFileID, strconv.FormatUint(position.FileID, 10)); err != nil {
		return err
	}
	return q.SetMeta(ctx, metaOffset, strconv.FormatInt(position.Offset, 10))
}
