package web

import (
	"context"
	"fmt"
	"net/http"
	"strconv"

	core "github.com/fromix-de/libgate/store"
	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/patchgate/internal/check"
	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/store"
)

type groupPage struct {
	Networks  []core.Network // approved networks of the group
	Tab       string
	Group     store.Group
	Members   []store.Client
	Clients   []store.Client
	Presets   []store.Preset
	Assigned  []int64
	Effective effective
	Check     checkView
	Kinds     []rule.Kind
	TTLs      []webui.TTLChoice
	// Own counts the members with an own TLS setting.
	OwnTLS int
	// Others are the hosts that are not members.
	Others []store.Client
	// Direct are the assigned lists, Other those that can be assigned.
	Direct []store.Preset
	Other  []store.Preset
}

func (s *Server) handleCreateGroup(w http.ResponseWriter, r *http.Request) {
	name, description, err := webui.NameForm(r)
	if err != nil {
		s.Fail(w, r, "/groups", err)
		return
	}
	var id int64
	err = s.record(r, "group.create", func(ctx context.Context, q store.Queries) (string, error) {
		var err error
		id, err = q.CreateGroup(ctx, name, description, s.Now())
		return name, err
	})
	if err != nil {
		s.Fail(w, r, "/groups", err)
		return
	}
	webui.Redirect(w, r, webui.GroupPath(id), "saved")
}

func (s *Server) handleGroup(w http.ResponseWriter, r *http.Request, id int64) {
	ctx := r.Context()
	q := s.store.Q()
	data := groupPage{Kinds: rule.Kinds, TTLs: s.TTLChoices(), Tab: "applies"}
	var err error
	if data.Group, err = q.GroupByID(ctx, id); err != nil {
		s.ServerError(w, r, err)
		return
	}
	loaders := []func() error{
		func() (err error) { data.Members, err = q.GroupMembers(ctx, id); return },
		func() (err error) { data.Networks, err = q.NetworksOfGroup(ctx, id, s.Now()); return },
		func() (err error) { data.Clients, err = q.ListClients(ctx); return },
		func() (err error) { data.Presets, err = q.ListPresets(ctx); return },
		func() (err error) { data.Assigned, err = q.AssignedPresetIDs(ctx, store.GroupTarget(id)); return },
		func() (err error) {
			data.Effective, err = s.groupEffective(ctx, q, data.Group, presetIndex(data.Presets))
			return
		},
		func() (err error) {
			targets := []approveTarget{{Value: "group:" + strconv.FormatInt(id, 10),
				Label: s.Renderer.Translator(r).T("check.for_group", data.Group.Name)}}
			data.Check, err = s.runCheck(r, "group", id, check.Subject{GroupIDs: []int64{id}}, targets)
			return
		},
	}
	for _, load := range loaders {
		if err := load(); err != nil {
			s.ServerError(w, r, err)
			return
		}
	}
	isMember := map[int64]bool{}
	for _, member := range data.Members {
		isMember[member.ID] = true
		if member.TLSMode != store.TLSInherit {
			data.OwnTLS++
		}
	}
	for _, client := range data.Clients {
		if !isMember[client.ID] {
			data.Others = append(data.Others, client)
		}
	}
	data.Direct, data.Other = splitPresets(data.Presets, data.Assigned)
	s.Renderer.Render(w, r, http.StatusOK, "group", "group.title", data)
}

func (s *Server) handleUpdateGroup(w http.ResponseWriter, r *http.Request, id int64) {
	s.RenameGroup(w, r, webui.BackTo(r, webui.GroupPath(id)), id)
}

func (s *Server) handleDeleteGroup(w http.ResponseWriter, r *http.Request, id int64) {
	err := s.change(r, "group.delete", func(ctx context.Context, q store.Queries) (string, error) {
		group, err := q.GroupByID(ctx, id)
		if err != nil {
			return "", err
		}
		return group.Name, q.DeleteGroup(ctx, id)
	})
	if err != nil {
		s.Fail(w, r, webui.GroupPath(id), err)
		return
	}
	webui.Redirect(w, r, "/groups", "deleted")
}

func (s *Server) handleAddMember(w http.ResponseWriter, r *http.Request, id int64) {
	clientID, err := webui.FormID(r, "client_id")
	if err == nil {
		err = s.addMember(r, id, clientID)
	}
	s.Answer(w, r, webui.BackTo(r, webui.GroupPath(id)), err, "saved")
}

// addMember puts a host into a group; both have to exist.
func (s *Server) addMember(r *http.Request, groupID, clientID int64) error {
	return s.change(r, "group.member.add", func(ctx context.Context, q store.Queries) (string, error) {
		for _, target := range []store.Target{store.GroupTarget(groupID), store.ClientTarget(clientID)} {
			if err := targetExists(ctx, q, target); err != nil {
				return "", err
			}
		}
		return fmt.Sprintf("group=%d client=%d", groupID, clientID), q.AddMember(ctx, groupID, clientID)
	})
}

func (s *Server) handleRemoveMember(w http.ResponseWriter, r *http.Request, id int64) {
	clientID, ok := webui.PathID(r, "client")
	if !ok {
		http.NotFound(w, r)
		return
	}
	err := s.change(r, "group.member.remove", func(ctx context.Context, q store.Queries) (string, error) {
		return fmt.Sprintf("group=%d client=%d", id, clientID), q.RemoveMember(ctx, id, clientID)
	})
	s.Answer(w, r, webui.BackTo(r, webui.GroupPath(id)), err, "saved")
}

func (s *Server) handleGroupPresets(w http.ResponseWriter, r *http.Request, id int64) {
	s.setAssignments(w, r, store.GroupTarget(id))
}

// handleGroupTogglePreset assigns a list to a group or takes it away.
func (s *Server) handleGroupTogglePreset(w http.ResponseWriter, r *http.Request, id int64) {
	s.togglePreset(w, r, store.GroupTarget(id))
}
