package web

// The group list: a table of all groups with filters, lists that can be
// added in place and bulk assignment of a list to several groups.

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/fromix-de/patchgate/internal/store"
	"github.com/fromix-de/patchgate/internal/validate"
)

// listedMembers is the number of member names a group row lists.
const listedMembers = 3

// TLS filter values of the group table.
var groupTLSFilters = []string{"bump", "splice"}

type groupFilter struct {
	Search     string
	List       string // "", "none" or a list id
	TLS        string // "", or one of groupTLSFilters
	Exceptions bool
}

// query returns the filter as URL query, with page when it is above one.
func (f groupFilter) query(page int) string {
	values := url.Values{}
	if f.Search != "" {
		values.Set("q", f.Search)
	}
	if f.List != "" {
		values.Set("list", f.List)
	}
	if f.TLS != "" {
		values.Set("tls", f.TLS)
	}
	if f.Exceptions {
		values.Set("exceptions", "1")
	}
	return listURL("/groups", values, page)
}

func (f groupFilter) matches(row groupRow, members []string, needle string) bool {
	if needle != "" && !strings.Contains(strings.ToLower(row.Group.Name+" "+row.Group.Description+" "+strings.Join(members, " ")), needle) {
		return false
	}
	switch f.List {
	case "":
	case "none":
		if len(row.Presets) > 0 {
			return false
		}
	default:
		if !slices.ContainsFunc(row.Presets, func(p store.Preset) bool { return strconv.FormatInt(p.ID, 10) == f.List }) {
			return false
		}
	}
	switch f.TLS {
	case "bump":
		if !row.Group.TLSBump {
			return false
		}
	case "splice":
		if row.Group.TLSBump {
			return false
		}
	}
	return !f.Exceptions || row.Exceptions > 0
}

// groupRow is one line of the group table.
type groupRow struct {
	Group      store.Group
	Members    []string
	More       int
	Presets    []store.Preset
	Exceptions int
	// Available are the lists that can still be assigned.
	Available []store.Preset
}

type groupsPage struct {
	Filter      groupFilter
	TLSFilters  []string
	Presets     []store.Preset
	Rows        []groupRow
	Total       int
	WithoutList int
	ClientCount int
	Ungrouped   []string
	UngroupedN  int
	MoreUngroup int
	Pager       pager
	PrevLink    string
	NextLink    string
	ReturnTo    string
	Filtered    bool
}

func (s *Server) handleGroups(w http.ResponseWriter, r *http.Request) {
	data, err := s.loadGroups(r)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.renderer.render(w, r, http.StatusOK, "groups", "nav.groups", data)
}

// parseGroupFilter reads the filter and the page number of the group table.
func parseGroupFilter(query url.Values) (groupFilter, int) {
	var filter groupFilter
	if search, err := validate.Text(query.Get("q"), 100); err == nil {
		filter.Search = strings.TrimSpace(search)
	}
	if list := query.Get("list"); list == "none" {
		filter.List = list
	} else if id, err := strconv.ParseInt(list, 10, 64); err == nil && id > 0 {
		filter.List = list
	}
	if slices.Contains(groupTLSFilters, query.Get("tls")) {
		filter.TLS = query.Get("tls")
	}
	filter.Exceptions = query.Get("exceptions") == "1"
	page, err := strconv.Atoi(query.Get("page"))
	if err != nil || page < 1 {
		page = 1
	}
	return filter, page
}

func (s *Server) loadGroups(r *http.Request) (groupsPage, error) {
	ctx := r.Context()
	q := s.store.Q()
	filter, page := parseGroupFilter(r.URL.Query())
	data := groupsPage{Filter: filter, TLSFilters: groupTLSFilters, Filtered: filter != groupFilter{}}
	groups, err := q.ListGroups(ctx)
	if err != nil {
		return groupsPage{}, err
	}
	clients, err := q.ListClients(ctx)
	if err != nil {
		return groupsPage{}, err
	}
	members, err := q.Memberships(ctx)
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
	_, groupRules, err := q.RuleCountsByTarget(ctx, s.now())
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
	needle := strings.ToLower(filter.Search)
	var rows []groupRow
	for _, group := range groups {
		row := groupRow{Group: group, Presets: assigned[group.ID], Exceptions: groupRules[group.ID]}
		if len(row.Presets) == 0 {
			data.WithoutList++
		}
		all := names[group.ID]
		if !filter.matches(row, all, needle) {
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
	data.Pager = paginate(len(rows), page, s.conf().UI.PageSize)
	data.Rows = rows[data.Pager.start:data.Pager.end]
	if data.Pager.Page > 1 {
		data.PrevLink = filter.query(data.Pager.Page - 1)
	}
	if data.Pager.Page < data.Pager.Pages {
		data.NextLink = filter.query(data.Pager.Page + 1)
	}
	data.ReturnTo = filter.query(data.Pager.Page)
	return data, nil
}

// handleBulkPresets assigns a list to the selected groups or takes it away.
func (s *Server) handleBulkPresets(w http.ResponseWriter, r *http.Request) {
	back := backTo(r, "/groups")
	groupIDs, err := formIDs(r, "group")
	if err != nil || len(groupIDs) == 0 {
		s.fail(w, r, back, errInvalidInput)
		return
	}
	presetID, err := formID(r, "preset_id")
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	assign := r.PostFormValue("action") == "add"
	if !assign && r.PostFormValue("action") != "remove" {
		s.fail(w, r, back, errInvalidInput)
		return
	}
	ctx := r.Context()
	err = s.applier.Change(ctx, func(q store.Queries) error {
		if _, err := q.PresetByID(ctx, presetID); err != nil {
			return err
		}
		for _, groupID := range groupIDs {
			if _, err := q.GroupByID(ctx, groupID); err != nil {
				return err
			}
			if err := q.SetAssignment(ctx, store.GroupTarget(groupID), presetID, assign, currentUser(r).Username, s.now()); err != nil {
				return err
			}
		}
		return s.audit(ctx, q, r, "assignment.set", fmt.Sprintf("groups=%v preset=%d assigned=%t", groupIDs, presetID, assign))
	})
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	redirect(w, r, back, "saved")
}
