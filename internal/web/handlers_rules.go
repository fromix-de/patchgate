package web

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/store"
)

type rulesPage struct {
	Filter      store.RuleFilter
	Rules       webui.EditTable
	Assignments webui.EditTable
	Clients     []store.Client
	Groups      []store.Group
}

func (s *Server) handleRules(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := s.store.Q()
	filter := store.RuleFilter{ClientID: webui.QueryID(r, "client"), GroupID: webui.QueryID(r, "group"), Search: webui.SearchText(r.URL.Query())}
	rules, err := q.ListRules(ctx, filter, s.Now())
	if err != nil {
		s.ServerError(w, r, err)
		return
	}
	assignments, err := q.ListAssignments(ctx, filter)
	if err != nil {
		s.ServerError(w, r, err)
		return
	}
	back := rulesReturn(filter)
	data := rulesPage{Filter: filter, Rules: s.ruleTable(r, rules, back), Assignments: s.assignmentTable(r, assignments, back)}
	if data.Clients, err = q.ListClients(ctx); err != nil {
		s.ServerError(w, r, err)
		return
	}
	if data.Groups, err = q.ListGroups(ctx); err != nil {
		s.ServerError(w, r, err)
		return
	}
	s.Renderer.Render(w, r, http.StatusOK, "rules", "nav.rules", data)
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
	return webui.ListURL("/rules", values, 1)
}

// handleCreateRule adds a rule from the client or group detail page.
func (s *Server) handleCreateRule(w http.ResponseWriter, r *http.Request) {
	target, err := ruleTarget(r)
	if err != nil {
		s.Fail(w, r, "/rules", err)
		return
	}
	back := webui.BackTo(r, targetPath(target))
	entry, err := s.ruleForm(r)
	if err != nil {
		s.Fail(w, r, back, err)
		return
	}
	entry.Target.Target = target
	err = s.change(r, "rule.create", func(ctx context.Context, q store.Queries) (string, error) {
		if err := targetExists(ctx, q, target); err != nil {
			return "", err
		}
		return s.putRule(ctx, q, r, entry)
	})
	done := s.ruleAdded(entry.Kind, entry.Value)
	if entry.Kind == rule.Wildcard && entry.Override.Protocol == rule.ProtocolTunnel {
		done = "rule_added_tunnel_wildcard"
	}
	s.Answer(w, r, back, err, done)
}

// ruleForm reads a rule without its target.
func (s *Server) ruleForm(r *http.Request) (store.Rule, error) {
	kind, value := r.PostFormValue("kind"), r.PostFormValue("value")
	if choice := r.PostFormValue("choice"); choice != "" {
		// "kind:value" from the approval choice of the check field.
		kind, value, _ = strings.Cut(choice, ":")
	}
	entry := store.Rule{TLSBump: r.PostFormValue("tls_bump") == "1"}
	var err error
	if entry.Kind, entry.Value, err = parseDestination(kind, value); err != nil {
		return entry, err
	}
	if entry.Override, err = rule.ParseOverride(entry.Kind, r.PostFormValue("port"), r.PostFormValue("protocol")); err != nil {
		return entry, err
	}
	if entry.TLSBump && !rule.CanForceBump(entry.Kind, entry.Override) {
		return entry, rule.ErrInvalidTLSBump
	}
	entry.ExpiresAt, err = s.ParseExpiry(r, s.Now())
	return entry, err
}

// putRule stores a rule and describes it for the audit log.
func (s *Server) putRule(ctx context.Context, q store.Queries, r *http.Request, entry store.Rule) (string, error) {
	_, err := q.PutRule(ctx, entry.Target.Target, entry.Kind, entry.Value, entry.Override, entry.TLSBump, entry.ExpiresAt,
		webui.CurrentUser(r).Username, s.Now())
	return describeRule(entry), err
}

// describeRule names a rule for the audit log.
func describeRule(entry store.Rule) string {
	details := fmt.Sprintf("%s %s %s", describeTarget(entry.Target.Target), entry.Kind, entry.Value)
	if !entry.Override.IsZero() {
		details += fmt.Sprintf(" port=%d/%s", entry.Override.Port, entry.Override.Protocol)
	}
	details += " " + webui.DescribeExpiry(entry.ExpiresAt)
	if entry.TLSBump {
		details += " tls=bump"
	}
	return details
}

// handleExtendRule gives an expiring rule a new lifetime.
func (s *Server) handleExtendRule(w http.ResponseWriter, r *http.Request, id int64) {
	expires, err := s.ParseExpiry(r, s.Now())
	if err == nil {
		err = s.change(r, "rule.extend", func(ctx context.Context, q store.Queries) (string, error) {
			return fmt.Sprintf("rule=%d %s", id, webui.DescribeExpiry(expires)), q.SetRuleExpiry(ctx, id, expires)
		})
	}
	s.Answer(w, r, webui.BackTo(r, "/"), err, "extended")
}

// ruleAdded returns the message for a new entry. The path of an https URL is
// only visible to an effective TLS inspection; the host stays blocked before.
func (s *Server) ruleAdded(kind rule.Kind, value string) string {
	if !kind.IsDomainKind() && strings.HasPrefix(value, "https://") && !s.tlsActive() {
		return "rule_added_needs_tls"
	}
	return "rule_added"
}

// ruleTarget reads the target of the form: the fields target_type and
// target_id, or target with both ("client:<id>" or "group:<id>").
func ruleTarget(r *http.Request) (store.Target, error) {
	if kind := r.PostFormValue("target_type"); kind != "" {
		return parseTarget(kind + ":" + r.PostFormValue("target_id"))
	}
	return parseTarget(r.PostFormValue("target"))
}

func (s *Server) handleDeleteRule(w http.ResponseWriter, r *http.Request, id int64) {
	err := s.change(r, "rule.delete", func(ctx context.Context, q store.Queries) (string, error) {
		existing, err := q.RuleByID(ctx, id)
		if err != nil {
			return "", err
		}
		return describeRule(existing), q.DeleteRule(ctx, id)
	})
	s.Answer(w, r, webui.BackTo(r, "/rules"), err, "rule_deleted")
}

func (s *Server) handleDeleteAssignment(w http.ResponseWriter, r *http.Request, id int64) {
	err := s.change(r, "assignment.delete", func(ctx context.Context, q store.Queries) (string, error) {
		return fmt.Sprintf("assignment=%d", id), q.DeleteAssignment(ctx, id)
	})
	s.Answer(w, r, webui.BackTo(r, "/rules"), err, "assignment_deleted")
}

// setAssignments replaces the presets assigned to target.
func (s *Server) setAssignments(w http.ResponseWriter, r *http.Request, target store.Target) {
	presetIDs, err := webui.FormIDs(r, "preset")
	if err == nil {
		err = s.change(r, "assignment.set", func(ctx context.Context, q store.Queries) (string, error) {
			if err := targetExists(ctx, q, target); err != nil {
				return "", err
			}
			for _, presetID := range presetIDs {
				if _, err := q.PresetByID(ctx, presetID); err != nil {
					return "", err
				}
			}
			return fmt.Sprintf("%s presets=%v", describeTarget(target), presetIDs),
				q.SetAssignments(ctx, target, presetIDs, webui.CurrentUser(r).Username, s.Now())
		})
	}
	s.Answer(w, r, webui.BackTo(r, targetPath(target)), err, "saved")
}

// togglePreset sets one assignment of target. The list is the form field
// preset_id; assign=1 assigns it.
func (s *Server) togglePreset(w http.ResponseWriter, r *http.Request, target store.Target) {
	presetID, err := webui.FormID(r, "preset_id")
	if err == nil {
		err = s.setAssignment(r, target, presetID)
	}
	s.Answer(w, r, webui.BackTo(r, targetPath(target)), err, "saved")
}

// setAssignment assigns a list to target or, without assign=1, takes it away.
func (s *Server) setAssignment(r *http.Request, target store.Target, presetID int64) error {
	assign := r.PostFormValue("assign") == "1"
	return s.change(r, "assignment.set", func(ctx context.Context, q store.Queries) (string, error) {
		return fmt.Sprintf("%s preset=%d assigned=%t", describeTarget(target), presetID, assign), s.assign(ctx, q, r, target, presetID, assign)
	})
}

// assign sets or removes an assignment; the target and the list have to exist.
func (s *Server) assign(ctx context.Context, q store.Queries, r *http.Request, target store.Target, presetID int64, assign bool) error {
	if err := targetExists(ctx, q, target); err != nil {
		return err
	}
	if _, err := q.PresetByID(ctx, presetID); err != nil {
		return err
	}
	return q.SetAssignment(ctx, target, presetID, assign, webui.CurrentUser(r).Username, s.Now())
}
