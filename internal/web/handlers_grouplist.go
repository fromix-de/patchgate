package web

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"

	core "github.com/fromix-de/libgate/store"
	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/patchgate/internal/store"
)

// The group list: a table of all groups with filters, lists that can be
// added in place and bulk assignment of a list to several groups.

// listedMembers is the number of member names a group row lists.
const listedMembers = 3

// TLS filter values of the group table.
var groupTLSFilters = []string{"bump", "splice"}

// groupRow is one line of the group table.
type groupRow struct {
	Networks   []core.Network // approved networks of the group
	Group      store.Group
	Members    []string
	More       int
	Presets    []store.Preset
	Exceptions int
	// Available are the lists that can still be assigned.
	Available []store.Preset
}

type groupsPage struct {
	Filter      tableFilter
	TLSFilters  []string
	Presets     []store.Preset
	Rows        []groupRow
	Total       int
	WithoutList int
	ClientCount int
	Ungrouped   []string
	UngroupedN  int
	MoreUngroup int
	Pager       webui.Pager
	Filtered    bool
}

func (s *Server) handleGroups(w http.ResponseWriter, r *http.Request) {
	data, err := s.loadGroups(r)
	if err != nil {
		s.ServerError(w, r, err)
		return
	}
	s.Renderer.Render(w, r, http.StatusOK, "groups", "nav.groups", data)
}

// matches reports whether the row, whose group has these members, is wanted.
func (r groupRow) matches(filter tableFilter, members []string) bool {
	text := strings.ToLower(r.Group.Name + " " + r.Group.Description + " " + strings.Join(members, " "))
	if !strings.Contains(text, strings.ToLower(filter.Search)) {
		return false
	}
	ids := make([]int64, 0, len(r.Presets))
	for _, preset := range r.Presets {
		ids = append(ids, preset.ID)
	}
	return filter.matchesMember(ids) && (filter.TLS == "" || (filter.TLS == "bump") == r.Group.TLSBump) &&
		(!filter.Exceptions || r.Exceptions > 0)
}

func (s *Server) loadGroups(r *http.Request) (groupsPage, error) {
	ctx := r.Context()
	q := s.store.Q()
	filter := parseTableFilter(r.URL.Query(), "list", groupTLSFilters)
	data := groupsPage{Filter: filter, TLSFilters: groupTLSFilters, Filtered: filter != tableFilter{}}
	groups, err := q.ListGroups(ctx)
	if err != nil {
		return groupsPage{}, err
	}
	clients, err := q.ListClients(ctx)
	if err != nil {
		return groupsPage{}, err
	}
	members, err := q.Queries.Memberships(ctx)
	if err != nil {
		return groupsPage{}, err
	}
	if data.Presets, err = q.ListPresets(ctx); err != nil {
		return groupsPage{}, err
	}
	assignments, err := q.ListAssignments(ctx, store.RuleFilter{})
	if err != nil {
		return groupsPage{}, err
	}
	networks, err := q.ActiveNetworks(ctx, s.Now())
	if err != nil {
		return groupsPage{}, err
	}
	_, groupRules, err := q.RuleCountsByTarget(ctx, s.Now())
	if err != nil {
		return groupsPage{}, err
	}
	data.ClientCount, data.Total = len(clients), len(groups)
	presetByID := presetIndex(data.Presets)
	assigned := map[int64][]store.Preset{}
	for _, assignment := range assignments {
		if assignment.Target.GroupID > 0 {
			assigned[assignment.Target.GroupID] = append(assigned[assignment.Target.GroupID], presetByID[assignment.PresetID])
		}
	}
	names := map[int64][]string{}
	for _, client := range clients {
		ids := members[client.ID]
		if len(ids) == 0 {
			data.UngroupedN++
			if len(data.Ungrouped) < listedMembers {
				data.Ungrouped = append(data.Ungrouped, client.DisplayName())
			}
		}
		for _, id := range ids {
			names[id] = append(names[id], client.DisplayName())
		}
	}
	data.MoreUngroup = data.UngroupedN - len(data.Ungrouped)
	var rows []groupRow
	for _, group := range groups {
		row := groupRow{Group: group, Presets: assigned[group.ID], Exceptions: groupRules[group.ID]}
		for _, network := range networks {
			if slices.Contains(network.GroupIDs, group.ID) {
				row.Networks = append(row.Networks, network)
			}
		}
		if len(row.Presets) == 0 {
			data.WithoutList++
		}
		all := names[group.ID]
		if !row.matches(filter, all) {
			continue
		}
		row.Members = all[:min(len(all), listedMembers)]
		row.More = len(all) - len(row.Members)
		for _, preset := range data.Presets {
			if !slices.ContainsFunc(row.Presets, func(p store.Preset) bool { return p.ID == preset.ID }) {
				row.Available = append(row.Available, preset)
			}
		}
		rows = append(rows, row)
	}
	data.Rows, data.Pager = webui.Paginate(r, rows, s.conf().UI.PageSize, filter.link("/groups", "list"))
	return data, nil
}

// bulkForm reads a form that adds the selected rows to one target or removes
// them: the ids of the rows, the id of the target and whether to add.
func bulkForm(r *http.Request, rows, target string) (ids []int64, id int64, add bool, err error) {
	if ids, err = webui.FormIDs(r, rows); err != nil || len(ids) == 0 {
		return nil, 0, false, webui.ErrNoSelection
	}
	if id, err = webui.FormID(r, target); err != nil {
		return nil, 0, false, err
	}
	action := r.PostFormValue("action")
	if action != "add" && action != "remove" {
		return nil, 0, false, webui.ErrInvalidInput
	}
	return ids, id, action == "add", nil
}

// handleBulkPresets assigns a list to the selected groups or takes it away.
func (s *Server) handleBulkPresets(w http.ResponseWriter, r *http.Request) {
	groupIDs, presetID, assign, err := bulkForm(r, "group", "preset_id")
	if err == nil {
		err = s.change(r, "assignment.set", func(ctx context.Context, q store.Queries) (string, error) {
			for _, groupID := range groupIDs {
				if err := s.assign(ctx, q, r, store.GroupTarget(groupID), presetID, assign); err != nil {
					return "", err
				}
			}
			return fmt.Sprintf("groups=%v preset=%d assigned=%t", groupIDs, presetID, assign), nil
		})
	}
	s.Answer(w, r, webui.BackTo(r, "/groups"), err, "saved")
}
