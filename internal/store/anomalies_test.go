package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestAnomalyReactions(t *testing.T) {
	db := openTestStore(t)
	ctx := context.Background()
	q := db.Q()
	now := time.Unix(1_800_000_000, 0)
	put := func(reaction AnomalyReaction) {
		t.Helper()
		reaction.CreatedBy, reaction.CreatedAt = "admin", now
		if err := q.PutAnomalyReaction(ctx, reaction); err != nil {
			t.Fatal(err)
		}
	}
	put(AnomalyReaction{Indicator: "fan_out", Address: "10.0.0.1", Kind: ReactionAck, Note: "first"})
	put(AnomalyReaction{Indicator: "fan_out", Address: "10.0.0.1", Kind: ReactionAck, Note: "replaced"})
	put(AnomalyReaction{Indicator: "fan_out", Address: "10.0.0.2", Kind: ReactionMute, ExpiresAt: now.Add(time.Hour)})
	put(AnomalyReaction{Indicator: "silent_hosts", Address: "10.0.0.3", Kind: ReactionExclude})

	reactions, err := q.ListAnomalyReactions(ctx, now)
	if err != nil || len(reactions) != 3 {
		t.Fatalf("list = %+v, %v", reactions, err)
	}
	byAddress := map[string]AnomalyReaction{}
	for _, reaction := range reactions {
		byAddress[reaction.Address] = reaction
	}
	if byAddress["10.0.0.1"].Note != "replaced" || !byAddress["10.0.0.3"].ExpiresAt.IsZero() ||
		!byAddress["10.0.0.2"].ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Errorf("reactions = %+v", byAddress)
	}

	// After the mute ended it is no longer listed and settling removes it,
	// together with the acknowledgement given by id.
	later := now.Add(2 * time.Hour)
	if reactions, _ = q.ListAnomalyReactions(ctx, later); len(reactions) != 2 {
		t.Fatalf("after expiry = %+v", reactions)
	}
	if err := q.SettleAnomalyReactions(ctx, []int64{byAddress["10.0.0.1"].ID}, later); err != nil {
		t.Fatal(err)
	}
	if reactions, _ = q.ListAnomalyReactions(ctx, now); len(reactions) != 1 || reactions[0].Address != "10.0.0.3" {
		t.Fatalf("after settling = %+v", reactions)
	}
	removed, err := q.DeleteAnomalyReaction(ctx, reactions[0].ID, now)
	if err != nil || removed.Kind != ReactionExclude {
		t.Fatalf("delete = %+v, %v", removed, err)
	}
	if _, err := q.DeleteAnomalyReaction(ctx, removed.ID, now); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete = %v", err)
	}
}
