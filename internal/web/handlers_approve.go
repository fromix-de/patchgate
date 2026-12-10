package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/squidlog"
	"github.com/fromix-de/patchgate/internal/store"
	"github.com/fromix-de/patchgate/internal/validate"
)

// The approval dialog turns a blocked request into an entry of a list
// (the normal way) or into a rule of a group or host (an exception), or
// ignores the destination.

// approveWhere is one place an approval can go.
type approveWhere struct {
	Value  string // "preset:<id>", "group:<id>" or "client"
	Name   string
	Kind   string // preset, group or client
	Hosts  int    // hosts the entry would apply to
	Groups int    // groups the list is assigned to (presets only)
	Covers bool   // the requesting host would be allowed by it
}

type approvePage struct {
	Entry     store.LogEntry
	Client    store.Client
	HasClient bool
	Groups    []store.Group
	Suffixes  []string
	ExactURL  string
	Prefixes  []string
	TLS       bool // TLS inspection is enabled
	// Presets are the lists that already apply to the host, OtherPresets
	// the remaining lists; both are offered in one selection field.
	Presets      []approveWhere
	OtherPresets []approveWhere
	Rules        []approveWhere // group and host exceptions
	Default      string         // preselected list "preset:<id>", "" for none
	// Decision is the preselected row: "list" or "ignore".
	Decision string
	TTLs     []ttlChoice
	ReturnTo string
	// Denied is the number of denied requests of the host to this
	// destination in the last 24 hours.
	Denied int64
}

func (s *Server) handleApproveForm(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.NotFound(w, r)
		return
	}
	back := safeReturn(r.URL.Query().Get("return_to"), "/log/open")
	data, err := s.loadApprovePage(r.Context(), id, back)
	if err != nil {
		if errors.Is(err, errInvalidInput) {
			s.fail(w, r, back, err)
			return
		}
		s.serverError(w, r, err)
		return
	}
	if r.URL.Query().Get("decision") == "ignore" {
		data.Decision = "ignore"
	}
	s.renderer.render(w, r, http.StatusOK, "approve", "approve.title", data)
}

func (s *Server) loadApprovePage(ctx context.Context, id int64, back string) (approvePage, error) {
	q := s.store.Q()
	entry, err := q.LogEntryByID(ctx, id)
	if err != nil {
		return approvePage{}, err
	}
	if entry.Host == "" {
		return approvePage{}, errInvalidInput
	}
	data := approvePage{Entry: entry, Suffixes: rule.WildcardSuffixes(entry.Host), TTLs: s.ttlChoices(),
		ReturnTo: back, Decision: "list", TLS: s.tlsActive(), Prefixes: squidlog.URLPrefixes(entry)}
	data.ExactURL, _ = squidlog.ExactURL(entry)
	if data.Client, err = q.ClientByAddress(ctx, entry.ClientIP); err == nil {
		data.HasClient = true
		if data.Groups, err = q.GroupsOfClient(ctx, data.Client.ID); err != nil {
			return approvePage{}, err
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return approvePage{}, err
	}
	policy, err := q.LoadPolicy(ctx, s.now())
	if err != nil {
		return approvePage{}, err
	}
	presets, err := q.ListPresets(ctx)
	if err != nil {
		return approvePage{}, err
	}
	data.Presets, data.OtherPresets = presetPlaces(policy, presets, data.Client, data.Groups)
	for _, group := range data.Groups {
		data.Rules = append(data.Rules, approveWhere{Value: "group:" + strconv.FormatInt(group.ID, 10),
			Name: group.Name, Kind: "group", Hosts: group.MemberCount, Covers: true})
	}
	data.Rules = append(data.Rules, approveWhere{Value: "client", Name: entry.ClientIP, Kind: "client", Hosts: 1, Covers: true})
	// Only a list that already applies to the host is preselected; without
	// one the admin has to choose a list consciously.
	if len(data.Presets) > 0 {
		data.Default = data.Presets[0].Value
	}
	pairs, err := q.DeniedPairs(ctx, s.now().Add(-24*time.Hour))
	if err != nil {
		return approvePage{}, err
	}
	for _, pair := range pairs {
		if pair.Latest.ClientIP == entry.ClientIP && pair.Latest.Host == entry.Host {
			data.Denied = pair.Count
		}
	}
	return data, nil
}

// presetPlaces describes every list with the hosts it applies to, split
// into the lists that already apply to the requesting host and the others.
func presetPlaces(policy store.Policy, presets []store.Preset, client store.Client, groups []store.Group) (covering, others []approveWhere) {
	ofClient := map[int64]bool{}
	for _, group := range groups {
		ofClient[group.ID] = true
	}
	for _, preset := range presets {
		place := approveWhere{Value: "preset:" + strconv.FormatInt(preset.ID, 10), Name: preset.Name, Kind: "preset"}
		hosts := map[string]struct{}{}
		for _, group := range policy.Groups {
			if !containsID(group.PresetIDs, preset.ID) {
				continue
			}
			place.Groups++
			if ofClient[group.ID] {
				place.Covers = true
			}
			for _, address := range group.Addresses {
				hosts[address] = struct{}{}
			}
		}
		for _, target := range policy.Clients {
			if !containsID(target.PresetIDs, preset.ID) {
				continue
			}
			if target.ID == client.ID {
				place.Covers = true
			}
			for _, address := range target.Addresses {
				hosts[address] = struct{}{}
			}
		}
		place.Hosts = len(hosts)
		if place.Covers {
			covering = append(covering, place)
		} else {
			others = append(others, place)
		}
	}
	return covering, others
}

func containsID(ids []int64, id int64) bool {
	for _, candidate := range ids {
		if candidate == id {
			return true
		}
	}
	return false
}

// handleApprove carries out the decision on a denied request: an entry in
// a list ("list"), an exception for a group or the host ("group:<id>",
// "client") or ignoring the destination ("ignore").
func (s *Server) handleApprove(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.NotFound(w, r)
		return
	}
	back := safeReturn(r.PostFormValue("return_to"), "/log/open")
	entry, err := s.store.Q().LogEntryByID(r.Context(), id)
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	kind, value, err := approvalValue(entry, r.PostFormValue("choice"))
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	decision, flash := r.PostFormValue("decision"), "approved"
	switch {
	case decision == "list":
		err = s.approveIntoPreset(r, r.PostFormValue("list"), kind, value)
	case decision == "client" || strings.HasPrefix(decision, "group:"):
		err = s.approveAsRule(r, entry.ClientIP, decision, kind, value)
	case decision == "ignore":
		err, flash = s.ignoreEntry(r, entry, kind, value), "ignored"
	default:
		err = errInvalidInput
	}
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	redirect(w, r, back, flash)
}

// approvalValue parses a "kind:value" choice and checks that the value
// really belongs to the log entry, so that this endpoint can not be used to
// approve arbitrary hosts.
func approvalValue(entry store.LogEntry, choice string) (rule.Kind, string, error) {
	kindValue, value, found := strings.Cut(choice, ":")
	kind, err := rule.ParseKind(kindValue)
	if !found || err != nil || entry.Host == "" {
		return "", "", errInvalidInput
	}
	normalized, err := rule.Normalize(kind, value)
	if err != nil {
		return "", "", err
	}
	switch kind {
	case rule.Domain:
		if normalized == entry.Host {
			return kind, normalized, nil
		}
	case rule.Wildcard:
		for _, suffix := range rule.WildcardSuffixes(entry.Host) {
			if normalized == suffix {
				return kind, normalized, nil
			}
		}
	case rule.URL:
		if exact, ok := squidlog.ExactURL(entry); ok && normalized == exact {
			return kind, normalized, nil
		}
	case rule.Prefix:
		for _, prefix := range squidlog.URLPrefixes(entry) {
			if normalized == prefix {
				return kind, normalized, nil
			}
		}
	}
	return "", "", errInvalidInput
}

// approveAsRule creates an exception. Every exception row of the form has
// its own lifetime fields, named with the row's value as suffix.
func (s *Server) approveAsRule(r *http.Request, clientIP, where string, kind rule.Kind, value string) error {
	now := s.now()
	expires, err := s.parseExpiryFields(r, now, "_"+where)
	if err != nil {
		return err
	}
	ctx := r.Context()
	return s.applier.Change(ctx, func(q store.Queries) error {
		clientID, err := ensureClient(ctx, q, clientIP, now)
		if err != nil {
			return err
		}
		target, err := approvalTarget(ctx, q, clientID, where)
		if err != nil {
			return err
		}
		if _, err := q.PutRule(ctx, target, kind, value, rule.Override{}, false, expires, currentUser(r).Username, now); err != nil {
			return err
		}
		return s.audit(ctx, q, r, "rule.create", describeRule(target, kind, value, rule.Override{}, expires))
	})
}

// approvalTarget resolves "client" or "group:<id>"; the group must be one
// of the client's groups.
func approvalTarget(ctx context.Context, q store.Queries, clientID int64, value string) (store.Target, error) {
	if value == "client" {
		return store.ClientTarget(clientID), nil
	}
	groupID, err := clientGroupID(ctx, q, clientID, value)
	if err != nil {
		return store.Target{}, err
	}
	return store.GroupTarget(groupID), nil
}

// clientGroupID parses "group:<id>" and checks that the client is a member.
func clientGroupID(ctx context.Context, q store.Queries, clientID int64, value string) (int64, error) {
	groupText, ok := strings.CutPrefix(value, "group:")
	groupID, err := strconv.ParseInt(groupText, 10, 64)
	if !ok || err != nil {
		return 0, errInvalidInput
	}
	groups, err := q.GroupsOfClient(ctx, clientID)
	if err != nil {
		return 0, err
	}
	for _, group := range groups {
		if group.ID == groupID {
			return groupID, nil
		}
	}
	return 0, errInvalidInput
}

func ensureClient(ctx context.Context, q store.Queries, address string, now time.Time) (int64, error) {
	client, err := q.ClientByAddress(ctx, address)
	if err == nil {
		return client.ID, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return 0, err
	}
	return q.CreateClient(ctx, address, "", now)
}

func (s *Server) approveIntoPreset(r *http.Request, where string, kind rule.Kind, value string) error {
	ctx := r.Context()
	now := s.now()
	return s.applier.Change(ctx, func(q store.Queries) error {
		presetID, err := s.presetForApproval(ctx, q, r, where, now)
		if err != nil {
			return err
		}
		if err := q.AddPresetRule(ctx, presetID, kind, value, "", now); err != nil && !errors.Is(err, store.ErrConflict) {
			return err
		}
		return s.audit(ctx, q, r, "preset.rule.add", fmt.Sprintf("preset=%d %s %s", presetID, kind, value))
	})
}

func (s *Server) presetForApproval(ctx context.Context, q store.Queries, r *http.Request, where string, now time.Time) (int64, error) {
	if idText, ok := strings.CutPrefix(where, "preset:"); ok {
		id, err := strconv.ParseInt(idText, 10, 64)
		if err != nil || id <= 0 {
			return 0, errInvalidInput
		}
		if _, err := q.PresetByID(ctx, id); err != nil {
			return 0, err
		}
		return id, nil
	}
	if where != "new" {
		return 0, errInvalidInput
	}
	name, err := validate.Name(strings.TrimSpace(r.PostFormValue("new_preset")))
	if err != nil {
		return 0, err
	}
	id, err := q.CreatePreset(ctx, name, "", now)
	if err != nil {
		return 0, err
	}
	if err := s.audit(ctx, q, r, "preset.create", name); err != nil {
		return 0, err
	}
	// A new list can be assigned to one of the host's groups right away,
	// otherwise it would not allow anything yet.
	if assign := r.PostFormValue("new_assign"); assign != "" {
		entry, err := q.LogEntryByID(ctx, mustPathID(r))
		if err != nil {
			return 0, err
		}
		client, err := q.ClientByAddress(ctx, entry.ClientIP)
		if err != nil {
			return 0, errInvalidInput
		}
		groupID, err := clientGroupID(ctx, q, client.ID, assign)
		if err != nil {
			return 0, err
		}
		if err := q.SetAssignment(ctx, store.GroupTarget(groupID), id, true, currentUser(r).Username, now); err != nil {
			return 0, err
		}
		if err := s.audit(ctx, q, r, "assignment.set", fmt.Sprintf("group=%d preset=%d assigned=true", groupID, id)); err != nil {
			return 0, err
		}
	}
	return id, nil
}

func mustPathID(r *http.Request) int64 {
	id, _ := pathID(r, "id")
	return id
}

func describeRule(target store.Target, kind rule.Kind, value string, override rule.Override, expires time.Time) string {
	subject := fmt.Sprintf("client=%d", target.ClientID)
	if target.IsGroup() {
		subject = fmt.Sprintf("group=%d", target.GroupID)
	}
	lifetime := "permanent"
	if !expires.IsZero() {
		lifetime = "until " + expires.UTC().Format(time.RFC3339)
	}
	if !override.IsZero() {
		value = fmt.Sprintf("%s port=%d/%s", value, override.Port, override.Protocol)
	}
	return fmt.Sprintf("%s %s %s %s", subject, kind, value, lifetime)
}
