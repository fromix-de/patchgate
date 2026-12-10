package web

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"

	"github.com/fromix-de/patchgate/internal/check"
	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/store"
	"github.com/fromix-de/patchgate/internal/validate"
)

const maxDescriptionLength = 500

type groupPage struct {
	Tab       string
	Group     store.Group
	Members   []store.Client
	Clients   []store.Client
	Presets   []store.Preset
	Assigned  []int64
	Effective effective
	Check     checkView
	Kinds     []rule.Kind
	TTLs      []ttlChoice
	// Own counts the members with an own TLS setting.
	OwnTLS int
	// Others are the hosts that are not members.
	Others []store.Client
	// Direct are the assigned lists, Other those that can be assigned.
	Direct []store.Preset
	Other  []store.Preset
}

// groupForm validates name and description of a group form.
func groupForm(r *http.Request) (string, string, error) {
	name, err := validate.Name(r.PostFormValue("name"))
	if err != nil {
		return "", "", err
	}
	description, err := validate.Text(r.PostFormValue("description"), maxDescriptionLength)
	return name, description, err
}

func (s *Server) handleCreateGroup(w http.ResponseWriter, r *http.Request) {
	name, description, err := groupForm(r)
	if err != nil {
		s.fail(w, r, "/groups", err)
		return
	}
	ctx := r.Context()
	var id int64
	err = s.store.InTx(ctx, func(q store.Queries) error {
		var err error
		if id, err = q.CreateGroup(ctx, name, description, s.now()); err != nil {
			return err
		}
		return s.audit(ctx, q, r, "group.create", name)
	})
	if err != nil {
		s.fail(w, r, "/groups", err)
		return
	}
	redirect(w, r, "/groups/"+strconv.FormatInt(id, 10), "saved")
}

func (s *Server) handleGroup(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	q := s.store.Q()
	data := groupPage{Kinds: rule.Kinds, TTLs: s.ttlChoices(), Tab: "applies"}
	var err error
	if data.Group, err = q.GroupByID(ctx, id); err != nil {
		s.serverError(w, r, err)
		return
	}
	loaders := []func() error{
		func() (err error) { data.Members, err = q.GroupMembers(ctx, id); return },
		func() (err error) { data.Clients, err = q.ListClients(ctx); return },
		func() (err error) { data.Presets, err = q.ListPresets(ctx); return },
		func() (err error) { data.Assigned, err = q.AssignedPresetIDs(ctx, store.GroupTarget(id)); return },
		func() (err error) {
			data.Effective, err = s.groupEffective(ctx, q, data.Group, presetIndex(data.Presets))
			return
		},
		func() (err error) {
			targets := []approveTarget{{Value: "group:" + strconv.FormatInt(id, 10),
				Label: s.renderer.translator(r).T("check.for_group", data.Group.Name)}}
			data.Check, err = s.runCheck(r, "group", id, check.Subject{GroupIDs: []int64{id}}, targets)
			return
		},
	}
	for _, load := range loaders {
		if err := load(); err != nil {
			s.serverError(w, r, err)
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
	for _, preset := range data.Presets {
		if slices.Contains(data.Assigned, preset.ID) {
			data.Direct = append(data.Direct, preset)
		} else {
			data.Other = append(data.Other, preset)
		}
	}
	s.renderer.render(w, r, http.StatusOK, "group", "group.title", data)
}

func (s *Server) handleUpdateGroup(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.NotFound(w, r)
		return
	}
	back := backTo(r, "/groups/"+strconv.FormatInt(id, 10))
	name, description, err := groupForm(r)
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	ctx := r.Context()
	err = s.store.InTx(ctx, func(q store.Queries) error {
		if err := q.UpdateGroup(ctx, id, name, description); err != nil {
			return err
		}
		return s.audit(ctx, q, r, "group.update", fmt.Sprintf("group=%d name=%q", id, name))
	})
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	redirect(w, r, back, "saved")
}

func (s *Server) handleDeleteGroup(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	err := s.applier.Change(ctx, func(q store.Queries) error {
		group, err := q.GroupByID(ctx, id)
		if err != nil {
			return err
		}
		if err := q.DeleteGroup(ctx, id); err != nil {
			return err
		}
		return s.audit(ctx, q, r, "group.delete", group.Name)
	})
	if err != nil {
		s.fail(w, r, "/groups/"+strconv.FormatInt(id, 10), err)
		return
	}
	redirect(w, r, "/groups", "deleted")
}

func (s *Server) handleAddMember(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.NotFound(w, r)
		return
	}
	back := backTo(r, "/groups/"+strconv.FormatInt(id, 10))
	clientID, err := formID(r, "client_id")
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	s.changeMembership(w, r, back, "group.member.add", func(q store.Queries) error {
		if _, err := q.GroupByID(r.Context(), id); err != nil {
			return err
		}
		if _, err := q.ClientByID(r.Context(), clientID); err != nil {
			return err
		}
		return q.AddMember(r.Context(), id, clientID)
	}, fmt.Sprintf("group=%d client=%d", id, clientID))
}

func (s *Server) handleRemoveMember(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	clientID, clientOK := pathID(r, "client")
	if !ok || !clientOK {
		http.NotFound(w, r)
		return
	}
	back := backTo(r, "/groups/"+strconv.FormatInt(id, 10))
	s.changeMembership(w, r, back, "group.member.remove", func(q store.Queries) error {
		return q.RemoveMember(r.Context(), id, clientID)
	}, fmt.Sprintf("group=%d client=%d", id, clientID))
}

func (s *Server) changeMembership(w http.ResponseWriter, r *http.Request, back, action string,
	mutate func(store.Queries) error, details string) {
	ctx := r.Context()
	err := s.applier.Change(ctx, func(q store.Queries) error {
		if err := mutate(q); err != nil {
			return err
		}
		return s.audit(ctx, q, r, action, details)
	})
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	redirect(w, r, back, "saved")
}

func (s *Server) handleGroupPresets(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.NotFound(w, r)
		return
	}
	s.setAssignments(w, r, store.GroupTarget(id), backTo(r, "/groups/"+strconv.FormatInt(id, 10)))
}
