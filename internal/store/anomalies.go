package store

import (
	"context"
	"fmt"
	"time"
)

// Kinds of reactions to an anomaly finding.
const (
	// ReactionAck acknowledges a finding until the host is no longer
	// flagged by the indicator.
	ReactionAck = "ack"
	// ReactionMute hides a finding until the reaction expires.
	ReactionMute = "mute"
	// ReactionExclude takes the host out of the indicator, permanently or
	// until the reaction expires.
	ReactionExclude = "exclude"
)

// AnomalyReaction is an administrator's reaction to a host flagged by an
// anomaly indicator. Hosts are identified by address, as the indicators
// also flag hosts that are not registered.
type AnomalyReaction struct {
	ID        int64
	Indicator string
	Address   string
	Kind      string
	Note      string
	ExpiresAt time.Time // zero: no end
	CreatedBy string
	CreatedAt time.Time
}

// Active reports whether the reaction has not expired at now.
func (r AnomalyReaction) Active(now time.Time) bool {
	return r.ExpiresAt.IsZero() || r.ExpiresAt.After(now)
}

// ListAnomalyReactions returns the reactions that are active at now,
// newest first.
func (q Queries) ListAnomalyReactions(ctx context.Context, now time.Time) ([]AnomalyReaction, error) {
	rows, err := q.q.QueryContext(ctx, `SELECT id, indicator, address, kind, note, expires_at, created_by, created_at
		FROM anomaly_reactions WHERE expires_at = 0 OR expires_at > ?
		ORDER BY created_at DESC, id DESC`, unixTime(now))
	if err != nil {
		return nil, fmt.Errorf("list anomaly reactions: %w", err)
	}
	defer rows.Close()
	var reactions []AnomalyReaction
	for rows.Next() {
		var reaction AnomalyReaction
		var expires, created int64
		if err := rows.Scan(&reaction.ID, &reaction.Indicator, &reaction.Address, &reaction.Kind, &reaction.Note,
			&expires, &reaction.CreatedBy, &created); err != nil {
			return nil, fmt.Errorf("scan anomaly reaction: %w", err)
		}
		reaction.ExpiresAt, reaction.CreatedAt = fromUnix(expires), fromUnix(created)
		reactions = append(reactions, reaction)
	}
	return reactions, rows.Err()
}

// PutAnomalyReaction stores a reaction. A reaction of the same kind to the
// same indicator and host is replaced.
func (q Queries) PutAnomalyReaction(ctx context.Context, reaction AnomalyReaction) error {
	var expires int64
	if !reaction.ExpiresAt.IsZero() {
		expires = unixTime(reaction.ExpiresAt)
	}
	_, err := q.q.ExecContext(ctx, `INSERT INTO anomaly_reactions (indicator, address, kind, note, expires_at, created_by, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (indicator, address, kind) DO UPDATE SET note = excluded.note, expires_at = excluded.expires_at,
			created_by = excluded.created_by, created_at = excluded.created_at`,
		reaction.Indicator, reaction.Address, reaction.Kind, reaction.Note, expires, reaction.CreatedBy,
		unixTime(reaction.CreatedAt))
	return wrap("put anomaly reaction", err)
}

// DeleteAnomalyReaction removes one reaction and returns it.
func (q Queries) DeleteAnomalyReaction(ctx context.Context, id int64, now time.Time) (AnomalyReaction, error) {
	reactions, err := q.ListAnomalyReactions(ctx, now)
	if err != nil {
		return AnomalyReaction{}, err
	}
	for _, reaction := range reactions {
		if reaction.ID != id {
			continue
		}
		err := affectedOne(q.q.ExecContext(ctx, "DELETE FROM anomaly_reactions WHERE id = ?", id))
		return reaction, wrap("delete anomaly reaction", err)
	}
	return AnomalyReaction{}, ErrNotFound
}

// SettleAnomalyReactions removes the reactions with the given ids, as
// well as every reaction that has expired at now.
func (q Queries) SettleAnomalyReactions(ctx context.Context, ids []int64, now time.Time) error {
	if _, err := q.q.ExecContext(ctx, "DELETE FROM anomaly_reactions WHERE expires_at > 0 AND expires_at <= ?",
		unixTime(now)); err != nil {
		return fmt.Errorf("delete expired anomaly reactions: %w", err)
	}
	for _, id := range ids {
		if _, err := q.q.ExecContext(ctx, "DELETE FROM anomaly_reactions WHERE id = ?", id); err != nil {
			return fmt.Errorf("delete anomaly reaction %d: %w", id, err)
		}
	}
	return nil
}
