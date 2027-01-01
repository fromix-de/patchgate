package web

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"

	core "github.com/fromix-de/libgate/store"
	"github.com/fromix-de/libgate/validate"
	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/patchgate/internal/check"
	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/store"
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
	// Through are the networks of the groups the host is in without being a
	// member itself.
	Through   map[int64]core.Network
	Presets   []store.Preset
	Assigned  []int64
	Effective effective
	Check     checkView
	Kinds     []rule.Kind
	TTLs      []webui.TTLChoice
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
func (p clientPage) TrafficBar() []webui.BarPart {
	allowed := max(0, p.Traffic.Requests-p.Traffic.Denied)
	return webui.Bar([]string{"allow", "deny"}, []int{int(allowed), int(p.Traffic.Denied)})
}

func (s *Server) handleCreateClient(w http.ResponseWriter, r *http.Request) {
	address, err := validate.HostIP(r.PostFormValue("address"))
	if err != nil {
		s.Fail(w, r, "/clients", err)
		return
	}
	alias, err := validate.OptionalName(r.PostFormValue("alias"))
	if err != nil {
		s.Fail(w, r, "/clients", err)
		return
	}
	var id int64
	err = s.record(r, "client.create", func(ctx context.Context, q store.Queries) (string, error) {
		var err error
		id, err = q.CreateClient(ctx, address.String(), alias, s.Now())
		return address.String(), err
	})
	if err != nil {
		s.Fail(w, r, "/clients", err)
		return
	}
	s.ptr.Enqueue(id, address.String())
	webui.Redirect(w, r, webui.ClientPath(id), "saved")
}

// handleClientResolve repeats the reverse lookup of a host.
func (s *Server) handleClientResolve(w http.ResponseWriter, r *http.Request, id int64) {
	s.ResolveClient(w, r, webui.ClientPath(id), s.ptr, id)
}

func (s *Server) handleClient(w http.ResponseWriter, r *http.Request, id int64) {
	data, err := s.loadClientPage(r, id)
	if err != nil {
		s.ServerError(w, r, err)
		return
	}
	s.Renderer.Render(w, r, http.StatusOK, "client", "client.title", data)
}

func (s *Server) loadClientPage(r *http.Request, id int64) (clientPage, error) {
	ctx := r.Context()
	q := s.store.Q()
	data := clientPage{Kinds: rule.Kinds, TTLs: s.TTLChoices(), TLSModes: store.TLSModes,
		Tab: "applies"}
	var err error
	if data.Client, err = q.ClientByID(ctx, id); err != nil {
		return clientPage{}, err
	}
	if data.Groups, err = q.ListGroups(ctx); err != nil {
		return clientPage{}, err
	}
	if data.MemberOf, data.Through, err = q.GroupsOfClient(ctx, id, s.Now()); err != nil {
		return clientPage{}, err
	}
	if data.Reactions, err = q.AnomalyReactionsTo(ctx, data.Client.Address, s.Now()); err != nil {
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
	data.Direct, data.Other = splitPresets(data.Presets, data.Assigned)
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
	now := s.Now()
	traffic, err := q.TrafficByClient(ctx, now.Add(-trafficWindow), now)
	if err != nil {
		return clientPage{}, err
	}
	data.Traffic = traffic[data.Client.Address]
	if data.Effective, err = s.clientEffective(ctx, q, id, data.MemberOf, presets); err != nil {
		return clientPage{}, err
	}
	targets := []approveTarget{{Value: "client:" + strconv.FormatInt(id, 10),
		Label: s.Renderer.Translator(r).T("check.for_host", data.Client.DisplayName())}}
	for _, group := range data.MemberOf {
		targets = append(targets, approveTarget{Value: "group:" + strconv.FormatInt(group.ID, 10),
			Label: s.Renderer.Translator(r).T("check.for_group", group.Name)})
	}
	subject := check.Subject{Address: data.Client.Address, ClientID: id, GroupIDs: data.MemberIDs}
	data.Check, err = s.runCheck(r, "client", id, subject, targets)
	return data, err
}

func (s *Server) handleUpdateClient(w http.ResponseWriter, r *http.Request, id int64) {
	s.RenameClient(w, r, webui.BackTo(r, webui.ClientPath(id)), id)
}

func (s *Server) handleDeleteClient(w http.ResponseWriter, r *http.Request, id int64) {
	err := s.change(r, "client.delete", func(ctx context.Context, q store.Queries) (string, error) {
		client, err := q.ClientByID(ctx, id)
		if err != nil {
			return "", err
		}
		return client.Address, q.DeleteClient(ctx, id)
	})
	if err != nil {
		s.Fail(w, r, webui.ClientPath(id), err)
		return
	}
	webui.Redirect(w, r, "/clients", "deleted")
}

func (s *Server) handleClientGroups(w http.ResponseWriter, r *http.Request, id int64) {
	groupIDs, err := webui.FormIDs(r, "group")
	if err == nil {
		err = s.change(r, "client.groups", func(ctx context.Context, q store.Queries) (string, error) {
			if _, err := q.ClientByID(ctx, id); err != nil {
				return "", err
			}
			for _, groupID := range groupIDs {
				if _, err := q.GroupByID(ctx, groupID); err != nil {
					return "", err
				}
			}
			return fmt.Sprintf("client=%d groups=%v", id, groupIDs), q.SetClientGroups(ctx, id, groupIDs)
		})
	}
	s.Answer(w, r, webui.BackTo(r, webui.ClientPath(id)), err, "saved")
}

func (s *Server) handleClientPresets(w http.ResponseWriter, r *http.Request, id int64) {
	s.setAssignments(w, r, store.ClientTarget(id))
}

// handleClientAddGroup puts a host into one more group.
func (s *Server) handleClientAddGroup(w http.ResponseWriter, r *http.Request, id int64) {
	groupID, err := webui.FormID(r, "group_id")
	if err == nil {
		err = s.addMember(r, groupID, id)
	}
	s.Answer(w, r, webui.BackTo(r, webui.ClientPath(id)), err, "saved")
}

// handleClientTogglePreset assigns one list to a host or takes it away.
func (s *Server) handleClientTogglePreset(w http.ResponseWriter, r *http.Request, id int64) {
	s.togglePreset(w, r, store.ClientTarget(id))
}
