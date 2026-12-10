package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/fromix-de/patchgate/internal/check"
	"github.com/fromix-de/patchgate/internal/dnsptr"
	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/store"
	"github.com/fromix-de/patchgate/internal/validate"
)

// viaPreset is a list a host gets through one of its groups.
type viaPreset struct {
	Preset store.Preset
	Group  store.Group
}

type clientPage struct {
	Tab       string
	Client    store.Client
	Groups    []store.Group // all groups
	MemberOf  []store.Group
	MemberIDs []int64
	Presets   []store.Preset
	Assigned  []int64
	Effective effective
	Check     checkView
	Kinds     []rule.Kind
	TTLs      []ttlChoice
	TLSModes  []store.TLSMode
	// TLSFrom names the group whose setting the host inherits; empty when
	// the host has its own setting or no group decrypts.
	TLSFrom     string
	TLSDecrypts bool
	// OtherGroups are the groups the host is not in.
	OtherGroups []store.Group
	// Direct are the lists assigned to the host itself, Via those of its
	// groups and Other the lists that can still be assigned.
	Direct  []store.Preset
	Via     []viaPreset
	Other   []store.Preset
	Traffic store.ClientTraffic
	// Reactions are the active reactions to anomaly findings of the host.
	Reactions []store.AnomalyReaction
}

// TrafficBar splits the requests of the last 24 hours into allowed and
// blocked for the small bar on the host page.
func (p clientPage) TrafficBar() []barPart {
	allowed := max(0, p.Traffic.Requests-p.Traffic.Denied)
	return bar([]string{"allow", "deny"}, []int{int(allowed), int(p.Traffic.Denied)})
}

func (s *Server) handleCreateClient(w http.ResponseWriter, r *http.Request) {
	addr, err := validate.IPAddress(r.PostFormValue("address"))
	if err != nil {
		s.fail(w, r, "/clients", err)
		return
	}
	alias, err := validate.OptionalName(r.PostFormValue("alias"))
	if err != nil {
		s.fail(w, r, "/clients", err)
		return
	}
	ctx := r.Context()
	var id int64
	err = s.store.InTx(ctx, func(q store.Queries) error {
		var err error
		if id, err = q.CreateClient(ctx, addr.String(), alias, s.now()); err != nil {
			return err
		}
		return s.audit(ctx, q, r, "client.create", addr.String())
	})
	if err != nil {
		s.fail(w, r, "/clients", err)
		return
	}
	s.ptr.Enqueue(id, addr.String())
	redirect(w, r, "/clients/"+strconv.FormatInt(id, 10), "saved")
}

// handleClientResolve repeats the reverse lookup of a host's address and
// stores the answer at once.
func (s *Server) handleClientResolve(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.NotFound(w, r)
		return
	}
	back := "/clients/" + strconv.FormatInt(id, 10)
	ctx := r.Context()
	client, err := s.store.Q().ClientByID(ctx, id)
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	_, err = s.ptr.ResolveNow(ctx, client.ID, client.Address)
	switch {
	case err == nil:
		redirect(w, r, back, "ptr_resolved")
	case errors.Is(err, dnsptr.ErrNotFound):
		redirect(w, r, back, "ptr_none")
	default:
		s.logger.Warn("reverse lookup failed", "address", client.Address, "error", err)
		s.fail(w, r, back, errPTRLookup)
	}
}

func (s *Server) handleClient(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.NotFound(w, r)
		return
	}
	data, err := s.loadClientPage(r, id)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.renderer.render(w, r, http.StatusOK, "client", "client.title", data)
}

func (s *Server) loadClientPage(r *http.Request, id int64) (clientPage, error) {
	ctx := r.Context()
	q := s.store.Q()
	data := clientPage{Kinds: rule.Kinds, TTLs: s.ttlChoices(), TLSModes: store.TLSModes,
		Tab: "applies"}
	var err error
	if data.Client, err = q.ClientByID(ctx, id); err != nil {
		return clientPage{}, err
	}
	if data.Groups, err = q.ListGroups(ctx); err != nil {
		return clientPage{}, err
	}
	if data.MemberOf, err = q.GroupsOfClient(ctx, id); err != nil {
		return clientPage{}, err
	}
	if data.Reactions, err = clientReactions(ctx, q, data.Client.Address, s.now()); err != nil {
		return clientPage{}, err
	}
	for _, group := range data.MemberOf {
		data.MemberIDs = append(data.MemberIDs, group.ID)
		if group.TLSBump && data.TLSFrom == "" {
			data.TLSFrom = group.Name
		}
	}
	switch data.Client.TLSMode {
	case store.TLSBump:
		data.TLSDecrypts, data.TLSFrom = true, ""
	case store.TLSSplice:
		data.TLSFrom = ""
	default:
		data.TLSDecrypts = data.TLSFrom != ""
	}
	if data.Presets, err = q.ListPresets(ctx); err != nil {
		return clientPage{}, err
	}
	if data.Assigned, err = q.AssignedPresetIDs(ctx, store.ClientTarget(id)); err != nil {
		return clientPage{}, err
	}
	presets := presetIndex(data.Presets)
	for _, preset := range data.Presets {
		if slices.Contains(data.Assigned, preset.ID) {
			data.Direct = append(data.Direct, preset)
		} else {
			data.Other = append(data.Other, preset)
		}
	}
	for _, group := range data.Groups {
		if !slices.Contains(data.MemberIDs, group.ID) {
			data.OtherGroups = append(data.OtherGroups, group)
		}
	}
	for _, group := range data.MemberOf {
		ids, err := q.AssignedPresetIDs(ctx, store.GroupTarget(group.ID))
		if err != nil {
			return clientPage{}, err
		}
		for _, presetID := range ids {
			data.Via = append(data.Via, viaPreset{Preset: presets[presetID], Group: group})
		}
	}
	now := s.now()
	traffic, err := q.TrafficByClient(ctx, now.Add(-trafficWindow), now)
	if err != nil {
		return clientPage{}, err
	}
	data.Traffic = traffic[data.Client.Address]
	if data.Effective, err = s.clientEffective(ctx, q, id, data.MemberOf, presets); err != nil {
		return clientPage{}, err
	}
	targets := []approveTarget{{Value: "client:" + strconv.FormatInt(id, 10),
		Label: s.renderer.translator(r).T("check.for_host", data.Client.DisplayName())}}
	for _, group := range data.MemberOf {
		targets = append(targets, approveTarget{Value: "group:" + strconv.FormatInt(group.ID, 10),
			Label: s.renderer.translator(r).T("check.for_group", group.Name)})
	}
	subject := check.Subject{Address: data.Client.Address, ClientID: id, GroupIDs: data.MemberIDs}
	data.Check, err = s.runCheck(r, "client", id, subject, targets)
	return data, err
}

func (s *Server) handleUpdateClient(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.NotFound(w, r)
		return
	}
	back := backTo(r, "/clients/"+strconv.FormatInt(id, 10))
	alias, err := validate.OptionalName(r.PostFormValue("alias"))
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	ctx := r.Context()
	err = s.store.InTx(ctx, func(q store.Queries) error {
		if err := q.SetClientAlias(ctx, id, alias); err != nil {
			return err
		}
		return s.audit(ctx, q, r, "client.alias", fmt.Sprintf("client=%d alias=%q", id, alias))
	})
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	redirect(w, r, back, "saved")
}

func (s *Server) handleDeleteClient(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	err := s.applier.Change(ctx, func(q store.Queries) error {
		client, err := q.ClientByID(ctx, id)
		if err != nil {
			return err
		}
		if err := q.DeleteClient(ctx, id); err != nil {
			return err
		}
		return s.audit(ctx, q, r, "client.delete", client.Address)
	})
	if err != nil {
		s.fail(w, r, "/clients/"+strconv.FormatInt(id, 10), err)
		return
	}
	redirect(w, r, "/clients", "deleted")
}

func (s *Server) handleClientGroups(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.NotFound(w, r)
		return
	}
	back := backTo(r, "/clients/"+strconv.FormatInt(id, 10))
	groupIDs, err := formIDs(r, "group")
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	ctx := r.Context()
	err = s.applier.Change(ctx, func(q store.Queries) error {
		if _, err := q.ClientByID(ctx, id); err != nil {
			return err
		}
		for _, groupID := range groupIDs {
			if _, err := q.GroupByID(ctx, groupID); err != nil {
				return err
			}
		}
		if err := q.SetClientGroups(ctx, id, groupIDs); err != nil {
			return err
		}
		return s.audit(ctx, q, r, "client.groups", fmt.Sprintf("client=%d groups=%v", id, groupIDs))
	})
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	redirect(w, r, back, "saved")
}

func (s *Server) handleClientPresets(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.NotFound(w, r)
		return
	}
	s.setAssignments(w, r, store.ClientTarget(id), backTo(r, "/clients/"+strconv.FormatInt(id, 10)))
}

// handleClientAddGroup puts a host into one more group.
func (s *Server) handleClientAddGroup(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.NotFound(w, r)
		return
	}
	back := backTo(r, "/clients/"+strconv.FormatInt(id, 10))
	groupID, err := formID(r, "group_id")
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	s.changeMembership(w, r, back, "group.member.add", func(q store.Queries) error {
		if _, err := q.GroupByID(r.Context(), groupID); err != nil {
			return err
		}
		if _, err := q.ClientByID(r.Context(), id); err != nil {
			return err
		}
		return q.AddMember(r.Context(), groupID, id)
	}, fmt.Sprintf("group=%d client=%d", groupID, id))
}

// handleClientTogglePreset assigns one list to a host or takes it away.
func (s *Server) handleClientTogglePreset(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.NotFound(w, r)
		return
	}
	s.togglePreset(w, r, store.ClientTarget(id), backTo(r, "/clients/"+strconv.FormatInt(id, 10)),
		func(q store.Queries) error {
			_, err := q.ClientByID(r.Context(), id)
			return err
		}, fmt.Sprintf("client=%d", id))
}

// clientReactions returns the active reactions to anomaly findings of the
// host at address.
func clientReactions(ctx context.Context, q store.Queries, address string, now time.Time) ([]store.AnomalyReaction, error) {
	reactions, err := q.ListAnomalyReactions(ctx, now)
	if err != nil {
		return nil, err
	}
	var result []store.AnomalyReaction
	for _, reaction := range reactions {
		if reaction.Address == address {
			result = append(result, reaction)
		}
	}
	return result, nil
}
