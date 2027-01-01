package anomaly

import (
	"context"
	"slices"
	"time"

	core "github.com/fromix-de/libgate/anomaly"
	"github.com/fromix-de/patchgate/internal/settings"
	"github.com/fromix-de/patchgate/internal/store"
)

// Evaluate computes the indicators for the window that ends at now and
// applies the administrators' reactions. Acknowledgements of hosts that
// are no longer flagged and expired reactions are removed.
func Evaluate(ctx context.Context, q store.Queries, cfg settings.Anomalies, now time.Time, location *time.Location,
	clients []store.Client, members map[int64][]int64, ignored []store.Ignored) ([]Indicator, error) {
	indicators, err := Load(ctx, q, cfg, now, location, clients, members, ignored)
	if err != nil {
		return nil, err
	}
	return core.Settle(ctx, q.Queries, indicators, now)
}

// LoadAll is Load with clients, memberships and ignore entries read from q.
func LoadAll(ctx context.Context, q store.Queries, cfg settings.Anomalies, now time.Time,
	location *time.Location) ([]Indicator, error) {
	clients, err := q.ListClients(ctx)
	if err != nil {
		return nil, err
	}
	members, err := q.Memberships(ctx, now)
	if err != nil {
		return nil, err
	}
	ignored, err := q.ListIgnored(ctx)
	if err != nil {
		return nil, err
	}
	return Load(ctx, q, cfg, now, location, clients, members, ignored)
}

// Known reports whether key names an indicator.
func Known(key string) bool { return slices.Contains(Keys, key) }
