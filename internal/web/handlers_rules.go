package web

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/store"
	"github.com/fromix-de/patchgate/internal/validate"
)

type rulesPage struct {
	Filter      store.RuleFilter
	ReturnTo    string
	Rules       []store.Rule
	Assignments []store.Assignment
	Clients     []store.Client
	Groups      []store.Group
}

func (s *Server) handleRules(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := s.store.Q()
	filter := store.RuleFilter{ClientID: queryID(r, "client"), GroupID: queryID(r, "group")}
	if search, err := validate.Text(r.URL.Query().Get("q"), 200); err == nil {
		filter.Search = search
	}
	data := rulesPage{Filter: filter, ReturnTo: rulesReturn(filter)}
	var err error
	if data.Rules, err = q.ListRules(ctx, filter, s.now()); err != nil {
		s.serverError(w, r, err)
		return
	}
	if data.Assignments, err = q.ListAssignments(ctx, filter); err != nil {
		s.serverError(w, r, err)
		return
	}
	if data.Clients, err = q.ListClients(ctx); err != nil {
		s.serverError(w, r, err)
		return
	}
	if data.Groups, err = q.ListGroups(ctx); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.renderer.render(w, r, http.StatusOK, "rules", "nav.rules", data)
}

// rulesReturn rebuilds the rules page URL from the validated filter.
func rulesReturn(filter store.RuleFilter) string {
	values := url.Values{}
	if filter.ClientID > 0 {
		values.Set("client", strconv.FormatInt(filter.ClientID, 10))
	}
	if filter.GroupID > 0 {
		values.Set("group", strconv.FormatInt(filter.GroupID, 10))
	}
	if filter.Search != "" {
		values.Set("q", filter.Search)
	}
	if len(values) == 0 {
		return "/rules"
	}
	return "/rules?" + values.Encode()
}

// handleCreateRule adds a rule from the client or group detail page.
func (s *Server) handleCreateRule(w http.ResponseWriter, r *http.Request) {
	target, back, err := ruleTarget(r)
	if err != nil {
		s.fail(w, r, "/rules", err)
		return
	}
	back = safeReturn(r.PostFormValue("return_to"), back)
	kindText, valueText := r.PostFormValue("kind"), r.PostFormValue("value")
	if choice := r.PostFormValue("choice"); choice != "" {
		// "kind:value" from the approval choice of the check field.
		kindText, valueText, _ = strings.Cut(choice, ":")
	}
	kind, err := rule.ParseKind(kindText)
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	value, err := rule.Normalize(kind, valueText)
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	override, err := rule.ParseOverride(kind, r.PostFormValue("port"), r.PostFormValue("protocol"))
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	tlsBump := r.PostFormValue("tls_bump") == "1"
	if tlsBump && !rule.CanForceBump(kind, override) {
		s.fail(w, r, back, rule.ErrInvalidTLSBump)
		return
	}
	now := s.now()
	expires, err := s.parseExpiry(r, now)
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	ctx := r.Context()
	err = s.applier.Change(ctx, func(q store.Queries) error {
		if err := targetExists(ctx, q, target); err != nil {
			return err
		}
		if _, err := q.PutRule(ctx, target, kind, value, override, tlsBump, expires, currentUser(r).Username, now); err != nil {
			return err
		}
		details := describeRule(target, kind, value, override, expires)
		if tlsBump {
			details += " tls=bump"
		}
		return s.audit(ctx, q, r, "rule.create", details)
	})
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	redirect(w, r, back, "rule_added")
}

// ruleTarget parses target_type/target_id, or a combined target
// ("client:<id>" or "group:<id>"), and returns the detail page of the target
// as redirect destination.
func ruleTarget(r *http.Request) (store.Target, string, error) {
	targetType, idText := r.PostFormValue("target_type"), r.PostFormValue("target_id")
	if combined := r.PostFormValue("target"); targetType == "" && combined != "" {
		targetType, idText, _ = strings.Cut(combined, ":")
	}
	id, err := strconv.ParseInt(idText, 10, 64)
	if err != nil || id <= 0 {
		return store.Target{}, "", errInvalidInput
	}
	switch targetType {
	case "client":
		return store.ClientTarget(id), "/clients/" + strconv.FormatInt(id, 10), nil
	case "group":
		return store.GroupTarget(id), "/groups/" + strconv.FormatInt(id, 10), nil
	default:
		return store.Target{}, "", errInvalidInput
	}
}

func targetExists(ctx context.Context, q store.Queries, target store.Target) error {
	if target.IsGroup() {
		_, err := q.GroupByID(ctx, target.GroupID)
		return err
	}
	_, err := q.ClientByID(ctx, target.ClientID)
	return err
}

func (s *Server) handleDeleteRule(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.NotFound(w, r)
		return
	}
	back := safeReturn(r.PostFormValue("return_to"), "/rules")
	ctx := r.Context()
	err := s.applier.Change(ctx, func(q store.Queries) error {
		existing, err := q.RuleByID(ctx, id)
		if err != nil {
			return err
		}
		if err := q.DeleteRule(ctx, id); err != nil {
			return err
		}
		return s.audit(ctx, q, r, "rule.delete",
			describeRule(existing.Target.Target, existing.Kind, existing.Value, existing.Override, existing.ExpiresAt))
	})
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	redirect(w, r, back, "rule_deleted")
}

func (s *Server) handleDeleteAssignment(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.NotFound(w, r)
		return
	}
	back := safeReturn(r.PostFormValue("return_to"), "/rules")
	ctx := r.Context()
	err := s.applier.Change(ctx, func(q store.Queries) error {
		if err := q.DeleteAssignment(ctx, id); err != nil {
			return err
		}
		return s.audit(ctx, q, r, "assignment.delete", fmt.Sprintf("assignment=%d", id))
	})
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	redirect(w, r, back, "assignment_deleted")
}

// setAssignments replaces the presets assigned to target.
func (s *Server) setAssignments(w http.ResponseWriter, r *http.Request, target store.Target, back string) {
	presetIDs, err := formIDs(r, "preset")
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	ctx := r.Context()
	err = s.applier.Change(ctx, func(q store.Queries) error {
		if err := targetExists(ctx, q, target); err != nil {
			return err
		}
		for _, presetID := range presetIDs {
			if _, err := q.PresetByID(ctx, presetID); err != nil {
				return err
			}
		}
		if err := q.SetAssignments(ctx, target, presetIDs, currentUser(r).Username, s.now()); err != nil {
			return err
		}
		return s.audit(ctx, q, r, "assignment.set",
			fmt.Sprintf("client=%d group=%d presets=%v", target.ClientID, target.GroupID, presetIDs))
	})
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	redirect(w, r, back, "saved")
}
