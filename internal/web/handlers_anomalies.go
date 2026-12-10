package web

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/fromix-de/patchgate/internal/anomaly"
	"github.com/fromix-de/patchgate/internal/store"
	"github.com/fromix-de/patchgate/internal/validate"
)

// handleAnomalyReaction stores a reaction to a host flagged by an anomaly
// indicator: acknowledge it, mute it for a while or exclude the host from
// the indicator.
func (s *Server) handleAnomalyReaction(w http.ResponseWriter, r *http.Request) {
	back := safeReturn(r.PostFormValue("return_to"), "/")
	reaction, err := s.parseAnomalyReaction(r)
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	ctx := r.Context()
	err = s.store.InTx(ctx, func(q store.Queries) error {
		if err := q.PutAnomalyReaction(ctx, reaction); err != nil {
			return err
		}
		return s.audit(ctx, q, r, "anomaly."+reaction.Kind, describeReaction(reaction))
	})
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	redirect(w, r, back, "anomaly_"+reaction.Kind)
}

// parseAnomalyReaction reads indicator, address, kind, note and, for
// muting and exclusion, the lifetime fields. Muting needs an end.
func (s *Server) parseAnomalyReaction(r *http.Request) (store.AnomalyReaction, error) {
	now := s.now()
	reaction := store.AnomalyReaction{Indicator: r.PostFormValue("indicator"), Kind: r.PostFormValue("kind"),
		CreatedBy: currentUser(r).Username, CreatedAt: now}
	if !anomaly.Known(reaction.Indicator) {
		return store.AnomalyReaction{}, errInvalidInput
	}
	address, err := validate.IPAddress(r.PostFormValue("address"))
	if err != nil {
		return store.AnomalyReaction{}, err
	}
	reaction.Address = address.String()
	if reaction.Note, err = validate.Text(strings.TrimSpace(r.PostFormValue("note")), 200); err != nil {
		return store.AnomalyReaction{}, err
	}
	switch reaction.Kind {
	case store.ReactionAck:
	case store.ReactionMute, store.ReactionExclude:
		if reaction.ExpiresAt, err = s.parseExpiry(r, now); err != nil {
			return store.AnomalyReaction{}, err
		}
		if reaction.Kind == store.ReactionMute && reaction.ExpiresAt.IsZero() {
			return store.AnomalyReaction{}, errInvalidTTL
		}
	default:
		return store.AnomalyReaction{}, errInvalidInput
	}
	return reaction, nil
}

// handleDeleteAnomalyReaction withdraws a reaction; the host is reported
// again while the indicator flags it.
func (s *Server) handleDeleteAnomalyReaction(w http.ResponseWriter, r *http.Request) {
	back := safeReturn(r.PostFormValue("return_to"), "/")
	id, ok := pathID(r, "id")
	if !ok {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	err := s.store.InTx(ctx, func(q store.Queries) error {
		reaction, err := q.DeleteAnomalyReaction(ctx, id, s.now())
		if err != nil {
			return err
		}
		return s.audit(ctx, q, r, "anomaly.reaction.delete", describeReaction(reaction))
	})
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	redirect(w, r, back, "anomaly_reaction_removed")
}

// reactionList is a table of reactions with the page, for the template
// reactionrows.
type reactionList struct {
	Page      Page
	Reactions []store.AnomalyReaction
	WithHost  bool // show the host column
	ReturnTo  string
}

func describeReaction(reaction store.AnomalyReaction) string {
	until := "permanent"
	if !reaction.ExpiresAt.IsZero() {
		until = reaction.ExpiresAt.UTC().Format(time.RFC3339)
	}
	if reaction.Kind == store.ReactionAck {
		until = "flagged"
	}
	return fmt.Sprintf("%s indicator=%s address=%s until=%s", reaction.Kind, reaction.Indicator, reaction.Address, until)
}
