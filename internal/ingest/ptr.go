package ingest

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/fromix-de/patchgate/internal/dnsptr"
	"github.com/fromix-de/patchgate/internal/store"
)

// PTRWorker resolves client names in the background and caches them in the
// database until their TTL expires.
type PTRWorker struct {
	// resolver returns the resolver to use; the server can change while
	// the worker runs.
	resolver    func() dnsptr.Resolver
	store       *store.Store
	minTTL      time.Duration
	maxTTL      time.Duration
	negativeTTL time.Duration
	logger      *slog.Logger

	queue   chan lookupJob
	mu      sync.Mutex
	pending map[int64]struct{}
}

type lookupJob struct {
	clientID int64
	address  netip.Addr
}

// PTRSettings configures a PTRWorker.
type PTRSettings struct {
	MinTTL      time.Duration
	MaxTTL      time.Duration
	NegativeTTL time.Duration
	QueueSize   int
}

// NewPTRWorker creates a worker. resolver is called for every lookup.
func NewPTRWorker(resolver func() dnsptr.Resolver, db *store.Store, settings PTRSettings, logger *slog.Logger) *PTRWorker {
	return &PTRWorker{
		resolver:    resolver,
		store:       db,
		minTTL:      settings.MinTTL,
		maxTTL:      settings.MaxTTL,
		negativeTTL: settings.NegativeTTL,
		logger:      logger,
		queue:       make(chan lookupJob, settings.QueueSize),
		pending:     map[int64]struct{}{},
	}
}

// Enqueue schedules a lookup unless one is already pending or the queue is
// full; the lookup is then retried the next time the client is seen.
func (w *PTRWorker) Enqueue(clientID int64, address string) {
	addr, err := netip.ParseAddr(address)
	if err != nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, busy := w.pending[clientID]; busy {
		return
	}
	select {
	case w.queue <- lookupJob{clientID: clientID, address: addr}:
		w.pending[clientID] = struct{}{}
	default:
	}
}

// Run processes lookups until ctx is cancelled.
func (w *PTRWorker) Run(ctx context.Context) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case job := <-w.queue:
			w.resolve(ctx, job)
			w.mu.Lock()
			delete(w.pending, job.clientID)
			w.mu.Unlock()
		}
	}
}

// errStore marks a lookup whose answer could not be stored.
var errStore = errors.New("store reverse lookup")

// ResolveNow looks address up right away and stores the answer like a
// background lookup. It returns dnsptr.ErrNotFound when the address has no
// PTR record.
func (w *PTRWorker) ResolveNow(ctx context.Context, clientID int64, address string) (dnsptr.Result, error) {
	addr, err := netip.ParseAddr(address)
	if err != nil {
		return dnsptr.Result{}, fmt.Errorf("parse client address: %w", err)
	}
	return w.lookup(ctx, lookupJob{clientID: clientID, address: addr})
}

func (w *PTRWorker) resolve(ctx context.Context, job lookupJob) {
	_, err := w.lookup(ctx, job)
	switch {
	case errors.Is(err, errStore):
		w.logger.Warn("storing reverse lookup failed", "address", job.address, "error", err)
	case err != nil && !errors.Is(err, dnsptr.ErrNotFound):
		w.logger.Debug("reverse lookup failed", "address", job.address, "error", err)
	}
}

// lookup resolves job and stores the name, the absence of a name or, after a
// failed lookup, the time of the next attempt.
func (w *PTRWorker) lookup(ctx context.Context, job lookupJob) (dnsptr.Result, error) {
	now := time.Now()
	result, err := w.resolver().Lookup(ctx, job.address)
	var storeErr error
	switch {
	case err == nil:
		storeErr = w.store.Q().SetClientPTR(ctx, job.clientID, result.Name, now.Add(w.clampTTL(result.TTL)))
	case errors.Is(err, dnsptr.ErrNotFound):
		storeErr = w.store.Q().SetClientPTR(ctx, job.clientID, "", now.Add(w.negativeTTL))
	default:
		storeErr = w.store.Q().DeferClientPTR(ctx, job.clientID, now.Add(w.negativeTTL))
	}
	if storeErr != nil && !errors.Is(storeErr, store.ErrNotFound) {
		return result, fmt.Errorf("%w: %w", errStore, storeErr)
	}
	return result, err
}

func (w *PTRWorker) clampTTL(ttl time.Duration) time.Duration {
	return min(max(ttl, w.minTTL), w.maxTTL)
}
