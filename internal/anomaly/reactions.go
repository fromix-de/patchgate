package anomaly

import (
	"context"
	"slices"
	"time"

	"github.com/fromix-de/patchgate/internal/settings"
	"github.com/fromix-de/patchgate/internal/store"
)

// finding identifies a host flagged by one indicator.
type finding struct {
	indicator string
	address   string
}

// Apply sorts the flagged hosts by the reactions active at now: excluded
// hosts are dropped, muted and acknowledged hosts move to Handled. It
// returns the ids of acknowledgements whose host is no longer flagged;
// they are settled, so that the host counts as new when it is flagged
// again.
func Apply(indicators []Indicator, reactions []store.AnomalyReaction, now time.Time) ([]Indicator, []int64) {
	byFinding := map[finding]map[string]store.AnomalyReaction{}
	for _, reaction := range reactions {
		if !reaction.Active(now) {
			continue
		}
		key := finding{reaction.Indicator, reaction.Address}
		if byFinding[key] == nil {
			byFinding[key] = map[string]store.AnomalyReaction{}
		}
		byFinding[key][reaction.Kind] = reaction
	}
	flagged := map[finding]bool{}
	for index := range indicators {
		var open, handled []Host
		for _, host := range indicators[index].Hosts {
			key := finding{indicators[index].Key, host.Address}
			flagged[key] = true
			kinds := byFinding[key]
			if _, excluded := kinds[store.ReactionExclude]; excluded {
				continue
			}
			reaction, muted := kinds[store.ReactionMute]
			if !muted {
				reaction, muted = kinds[store.ReactionAck]
			}
			if muted {
				host.Reaction = reaction
				handled = append(handled, host)
			} else {
				open = append(open, host)
			}
		}
		indicators[index].Hosts, indicators[index].Handled = open, handled
	}
	var settled []int64
	for _, reaction := range reactions {
		if reaction.Kind == store.ReactionAck && !flagged[finding{reaction.Indicator, reaction.Address}] {
			settled = append(settled, reaction.ID)
		}
	}
	return indicators, settled
}

// Evaluate computes the indicators for the window that ends at now and
// applies the administrators' reactions. Acknowledgements of hosts that
// are no longer flagged and expired reactions are removed.
func Evaluate(ctx context.Context, q store.Queries, cfg settings.Anomalies, now time.Time, location *time.Location,
	clients []store.Client, members map[int64][]int64, ignored []store.Ignored) ([]Indicator, error) {
	indicators, err := Load(ctx, q, cfg, now, location, clients, members, ignored)
	if err != nil {
		return nil, err
	}
	reactions, err := q.ListAnomalyReactions(ctx, now)
	if err != nil {
		return nil, err
	}
	indicators, settled := Apply(indicators, reactions, now)
	return indicators, q.SettleAnomalyReactions(ctx, settled, now)
}

// EvaluateAll is Evaluate with clients, memberships and ignore entries
// read from q.
func EvaluateAll(ctx context.Context, q store.Queries, cfg settings.Anomalies, now time.Time,
	location *time.Location) ([]Indicator, error) {
	clients, err := q.ListClients(ctx)
	if err != nil {
		return nil, err
	}
	members, err := q.Memberships(ctx)
	if err != nil {
		return nil, err
	}
	ignored, err := q.ListIgnored(ctx)
	if err != nil {
		return nil, err
	}
	return Evaluate(ctx, q, cfg, now, location, clients, members, ignored)
}

// Known reports whether key names an indicator.
func Known(key string) bool { return slices.Contains(Keys, key) }
