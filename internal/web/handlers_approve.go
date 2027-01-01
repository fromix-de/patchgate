package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fromix-de/libgate/validate"
	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/squidlog"
	"github.com/fromix-de/patchgate/internal/store"
)

// The approval dialog turns a blocked request into an entry of a list
// (the normal way) or into a rule of a group or host (an exception), or
// ignores the destination.

// approveWhere is one place an approval can go.
type approveWhere struct {
	Value string // "preset:<id>", "group:<id>" or "client"
	Name  string
	Kind  string // preset, group or client
	Hosts int    // hosts the entry would apply to
	// Networks are the approved networks the entry would apply to as well.
	Networks []string
	Groups   int  // groups the list is assigned to (presets only)
	Covers   bool // the requesting host would be allowed by it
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
	TTLs     []webui.TTLChoice
	ReturnTo string
	// Denied is the number of denied requests of the host to this
	// destination in the last 24 hours.
	Denied int64
	// OwnPort is the port of a CONNECT that the port table does not allow;
	// a rule is then created with this port. 0 otherwise.
	OwnPort int
}

func (s *Server) handleApproveForm(w http.ResponseWriter, r *http.Request, id int64) {
	back := webui.SafeReturn(r.URL.Query().Get("return_to"), "/log/open")
	data, err := s.loadApprovePage(r.Context(), id, back)
	if err != nil {
		if errors.Is(err, webui.ErrInvalidInput) {
			s.Fail(w, r, back, err)
			return
		}
		s.ServerError(w, r, err)
		return
	}
	if r.URL.Query().Get("decision") == "ignore" {
		data.Decision = "ignore"
	}
	s.Renderer.Render(w, r, http.StatusOK, "approve", "approve.title", data)
}

func (s *Server) loadApprovePage(ctx context.Context, id int64, back string) (approvePage, error) {
	q := s.store.Q()
	entry, err := q.LogEntryByID(ctx, id)
	if err != nil {
		return approvePage{}, err
	}
	if entry.Host == "" {
		return approvePage{}, webui.ErrInvalidInput
	}
	data := approvePage{Entry: entry, Suffixes: rule.WildcardSuffixes(entry.Host), TTLs: s.TTLChoices(),
		ReturnTo: back, Decision: "list", TLS: s.tlsActive(), Prefixes: squidlog.URLPrefixes(entry)}
	data.ExactURL, _ = squidlog.ExactURL(entry)
	if data.Client, err = q.ClientByAddress(ctx, entry.ClientIP); err == nil {
		data.HasClient = true
		if data.Groups, _, err = q.GroupsOfClient(ctx, data.Client.ID, s.Now()); err != nil {
			return approvePage{}, err
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return approvePage{}, err
	}
	policy, err := q.LoadPolicy(ctx, s.Now())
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
			Name: group.Name, Kind: "group", Hosts: group.MemberCount, Networks: networkNames(policy, group.ID), Covers: true})
	}
	data.Rules = append(data.Rules, approveWhere{Value: "client", Name: entry.ClientIP, Kind: "client", Hosts: 1, Covers: true})
	// Only a list that already applies to the host is preselected; without
	// one the admin has to choose a list consciously.
	if len(data.Presets) > 0 {
		data.Default = data.Presets[0].Value
	}
	// Lists apply only to the ports of the port table; for another port
	// only a rule with its own port helps, so a rule is preselected.
	if data.OwnPort = ownPort(policy.Ports, entry); data.OwnPort > 0 {
		data.Decision = data.Rules[0].Value
	}
	pairs, err := q.DeniedPairs(ctx, s.Now().Add(-24*time.Hour))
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
			if !slices.Contains(group.PresetIDs, preset.ID) {
				continue
			}
			place.Groups++
			if ofClient[group.ID] {
				place.Covers = true
			}
			for _, address := range group.Addresses {
				hosts[address] = struct{}{}
			}
			place.Networks = append(place.Networks, networkNames(policy, group.ID)...)
		}
		slices.Sort(place.Networks)
		place.Networks = slices.Compact(place.Networks)
		for _, target := range policy.Clients {
			if !slices.Contains(target.PresetIDs, preset.ID) {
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

// networkNames are the approved networks of a group.
func networkNames(policy store.Policy, groupID int64) []string {
	var names []string
	for _, group := range policy.Groups {
		if group.ID == groupID {
			for _, network := range group.Networks {
				names = append(names, network.Prefix.String())
			}
		}
	}
	return names
}

// handleApprove carries out the decision on a denied request: an entry in
// a list ("list"), an exception for a group or the host ("group:<id>",
// "client") or ignoring the destination ("ignore").
func (s *Server) handleApprove(w http.ResponseWriter, r *http.Request, id int64) {
	back := webui.BackTo(r, "/log/open")
	entry, err := s.store.Q().LogEntryByID(r.Context(), id)
	if err != nil {
		s.Fail(w, r, back, err)
		return
	}
	kind, value, err := approvalValue(entry, r.PostFormValue("choice"))
	if err != nil {
		s.Fail(w, r, back, err)
		return
	}
	decision, flash := r.PostFormValue("decision"), "approved"
	switch {
	case decision == "list":
		err = s.approveIntoPreset(r, entry.ClientIP, r.PostFormValue("list"), kind, value)
	case decision == "client" || strings.HasPrefix(decision, "group:"):
		exception := store.Rule{Kind: kind, Value: value}
		if exception.Override, err = s.approvalOverride(r, entry); err == nil {
			err = s.approveAsRule(r, entry.ClientIP, decision, exception)
		}
	case decision == "ignore":
		err, flash = s.ignoreEntry(r, entry, kind, value), "ignored"
	default:
		err = webui.ErrInvalidInput
	}
	s.Answer(w, r, back, err, flash)
}

// approvalValue parses a "kind:value" choice and checks that the value
// really belongs to the log entry, so that this endpoint can not be used to
// approve arbitrary hosts.
func approvalValue(entry store.LogEntry, choice string) (rule.Kind, string, error) {
	if entry.Host == "" {
		return "", "", webui.ErrInvalidInput
	}
	kindText, value, _ := strings.Cut(choice, ":")
	kind, normalized, err := parseDestination(kindText, value)
	if err != nil {
		return "", "", err
	}
	switch kind {
	case rule.Domain:
		if normalized == entry.Host {
			return kind, normalized, nil
		}
	case rule.Wildcard:
		if slices.Contains(rule.WildcardSuffixes(entry.Host), normalized) {
			return kind, normalized, nil
		}
	case rule.URL:
		if exact, ok := squidlog.ExactURL(entry); ok && normalized == exact {
			return kind, normalized, nil
		}
	case rule.Prefix:
		if slices.Contains(squidlog.URLPrefixes(entry), normalized) {
			return kind, normalized, nil
		}
	}
	return "", "", webui.ErrInvalidInput
}

// ownPort returns the port of a CONNECT that the port table does not allow
// for CONNECT (no https or tunnel port), 0 otherwise.
func ownPort(ports []store.Port, entry store.LogEntry) int {
	port, ok := squidlog.ConnectPort(entry)
	if !ok {
		return 0
	}
	for _, candidate := range ports {
		if candidate.Port == port && (candidate.Protocol == rule.ProtocolHTTPS || candidate.Protocol == rule.ProtocolTunnel) {
			return 0
		}
	}
	return port
}

// approvalOverride returns the port and protocol of a rule for a CONNECT to
// a port outside the port table. The port comes from the log entry, the
// protocol (tunnel or https) from the form.
func (s *Server) approvalOverride(r *http.Request, entry store.LogEntry) (rule.Override, error) {
	ports, err := s.store.Q().ListPorts(r.Context())
	if err != nil {
		return rule.Override{}, err
	}
	port := ownPort(ports, entry)
	if port == 0 {
		return rule.Override{}, nil
	}
	protocol := r.PostFormValue("protocol")
	if protocol != rule.ProtocolTunnel && protocol != rule.ProtocolHTTPS {
		return rule.Override{}, webui.ErrInvalidInput
	}
	return rule.Override{Port: port, Protocol: protocol}, nil
}

// approveAsRule creates an exception. Every exception row of the form has
// its own lifetime fields, named with the row's value as suffix.
func (s *Server) approveAsRule(r *http.Request, clientIP, where string, entry store.Rule) error {
	now := s.Now()
	var err error
	if entry.ExpiresAt, err = s.ParseExpiryFields(r, now, "_"+where); err != nil {
		return err
	}
	return s.change(r, "rule.create", func(ctx context.Context, q store.Queries) (string, error) {
		var err error
		if entry.Target.Target, err = approvalTarget(ctx, q, clientIP, where, now); err != nil {
			return "", err
		}
		return s.putRule(ctx, q, r, entry)
	})
}

// approvalTarget resolves "client" or "group:<id>" for the host at address,
// which is created when it is unknown; it must be in the group.
func approvalTarget(ctx context.Context, q store.Queries, address, value string, now time.Time) (store.Target, error) {
	clientID, err := ensureClient(ctx, q, address, now)
	if err != nil {
		return store.Target{}, err
	}
	if value == "client" {
		return store.ClientTarget(clientID), nil
	}
	target, err := parseTarget(value)
	if err != nil || !target.IsGroup() {
		return store.Target{}, webui.ErrInvalidInput
	}
	groups, _, err := q.GroupsOfClient(ctx, clientID, now)
	if err == nil && !slices.ContainsFunc(groups, func(group store.Group) bool { return group.ID == target.GroupID }) {
		err = webui.ErrInvalidInput
	}
	return target, err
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

func (s *Server) approveIntoPreset(r *http.Request, clientIP, where string, kind rule.Kind, value string) error {
	return s.change(r, "preset.rule.add", func(ctx context.Context, q store.Queries) (string, error) {
		presetID, err := s.presetForApproval(ctx, q, r, clientIP, where)
		if err != nil {
			return "", err
		}
		if err = q.AddPresetRule(ctx, presetID, kind, value, "", s.Now()); errors.Is(err, store.ErrConflict) {
			err = nil // the list has the destination already
		}
		return fmt.Sprintf("preset=%d %s %s", presetID, kind, value), err
	})
}

// presetForApproval returns the list an approval goes to: "preset:<id>" or
// "new" for one with the name in the form.
func (s *Server) presetForApproval(ctx context.Context, q store.Queries, r *http.Request, clientIP, where string) (int64, error) {
	if number, ok := strings.CutPrefix(where, "preset:"); ok {
		id, err := strconv.ParseInt(number, 10, 64)
		if err != nil || id <= 0 {
			return 0, webui.ErrInvalidInput
		}
		_, err = q.PresetByID(ctx, id)
		return id, err
	}
	if where != "new" {
		return 0, webui.ErrInvalidInput
	}
	name, err := validate.Name(strings.TrimSpace(r.PostFormValue("new_preset")))
	if err != nil {
		return 0, err
	}
	id, err := q.CreatePreset(ctx, name, "", s.Now())
	if err != nil {
		return 0, err
	}
	if err := s.Audit(ctx, q, r, "preset.create", name); err != nil {
		return 0, err
	}
	// A new list can be assigned to one of the host's groups right away,
	// otherwise it would not allow anything yet.
	group := r.PostFormValue("new_assign")
	if group == "" {
		return id, nil
	}
	target, err := approvalTarget(ctx, q, clientIP, group, s.Now())
	if err == nil && !target.IsGroup() {
		err = webui.ErrInvalidInput
	}
	if err == nil {
		err = s.assign(ctx, q, r, target, id, true)
	}
	if err != nil {
		return 0, err
	}
	return id, s.Audit(ctx, q, r, "assignment.set", fmt.Sprintf("%s preset=%d assigned=true", describeTarget(target), id))
}
