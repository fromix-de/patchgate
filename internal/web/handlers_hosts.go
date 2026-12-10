package web

// The host list: a table of all hosts with filters and bulk changes of
// group membership.

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fromix-de/patchgate/internal/store"
	"github.com/fromix-de/patchgate/internal/validate"
)

// trafficWindow is the period of the traffic columns of the host table and
// the host page.
const trafficWindow = 24 * time.Hour

// TLS filter values of the host table.
var hostTLSFilters = []string{"bump", "splice", "own"}

type hostFilter struct {
	Search     string
	Group      string // "", "none" or a group id
	TLS        string // "", or one of hostTLSFilters
	Exceptions bool
}

// query returns the filter as URL query, with page when it is above one.
func (f hostFilter) query(page int) string {
	values := url.Values{}
	if f.Search != "" {
		values.Set("q", f.Search)
	}
	if f.Group != "" {
		values.Set("group", f.Group)
	}
	if f.TLS != "" {
		values.Set("tls", f.TLS)
	}
	if f.Exceptions {
		values.Set("exceptions", "1")
	}
	return listURL("/clients", values, page)
}

// listURL returns path with the filter values and page when it is above one.
func listURL(path string, values url.Values, page int) string {
	if page > 1 {
		values.Set("page", strconv.Itoa(page))
	}
	if len(values) == 0 {
		return path
	}
	return path + "?" + values.Encode()
}

// pager is one page of a table: rows start to end (exclusive) of all,
// First and Last count from one for display.
type pager struct {
	Page, Pages, First, Last, Matching int
	start, end                         int
}

// paginate cuts n rows into pages of size and clamps page to them.
func paginate(n, page, size int) pager {
	size = max(size, 1)
	result := pager{Pages: max((n+size-1)/size, 1), Matching: n}
	result.Page = min(max(page, 1), result.Pages)
	result.start = (result.Page - 1) * size
	result.end = min(result.start+size, n)
	if n > 0 {
		result.First, result.Last = result.start+1, result.end
	}
	return result
}

// hostRow is one line of the host table.
type hostRow struct {
	Client       store.Client
	Groups       []store.Group
	Destinations int
	Exceptions   int
	// TLS is bump or splice for an own setting, inherit-bump when a group
	// decrypts and inherit otherwise.
	TLS      string
	TLSFrom  string
	Requests int64
	Blocks   int64
	Silent   bool
}

type hostsPage struct {
	Filter     hostFilter
	TLSFilters []string
	Groups     []store.Group
	Rows       []hostRow
	Total      int
	Ungrouped  int
	Silent     int
	Pager      pager
	PrevLink   string
	NextLink   string
	ReturnTo   string
	Filtered   bool
}

func (s *Server) handleClients(w http.ResponseWriter, r *http.Request) {
	data, err := s.loadHosts(r)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.renderer.render(w, r, http.StatusOK, "clients", "nav.clients", data)
}

func (s *Server) loadHosts(r *http.Request) (hostsPage, error) {
	ctx := r.Context()
	q := s.store.Q()
	query := r.URL.Query()
	data := hostsPage{TLSFilters: hostTLSFilters}
	page := 1
	if search, err := validate.Text(query.Get("q"), 100); err == nil {
		data.Filter.Search = strings.TrimSpace(search)
	}
	if group := query.Get("group"); group == "none" {
		data.Filter.Group = group
	} else if id, err := strconv.ParseInt(group, 10, 64); err == nil && id > 0 {
		data.Filter.Group = group
	}
	if slices.Contains(hostTLSFilters, query.Get("tls")) {
		data.Filter.TLS = query.Get("tls")
	}
	data.Filter.Exceptions = query.Get("exceptions") == "1"
	if number, err := strconv.Atoi(query.Get("page")); err == nil && number > 1 {
		page = number
	}
	data.Filtered = data.Filter != hostFilter{}

	clients, err := q.ListClients(ctx)
	if err != nil {
		return hostsPage{}, err
	}
	if data.Groups, err = q.ListGroups(ctx); err != nil {
		return hostsPage{}, err
	}
	members, err := q.Memberships(ctx)
	if err != nil {
		return hostsPage{}, err
	}
	now := s.now()
	ruleCounts, _, err := q.RuleCountsByTarget(ctx, now)
	if err != nil {
		return hostsPage{}, err
	}
	policy, err := q.LoadPolicy(ctx, now)
	if err != nil {
		return hostsPage{}, err
	}
	traffic, err := q.TrafficByClient(ctx, now.Add(-trafficWindow), now)
	if err != nil {
		return hostsPage{}, err
	}
	destinations := destinationCounts(policy, members)
	groups := make(map[int64]store.Group, len(data.Groups))
	for _, group := range data.Groups {
		groups[group.ID] = group
	}
	silent := s.live.Values().Anomalies.SilentHosts
	silentBefore := now.AddDate(0, 0, -silent.Days)

	data.Total = len(clients)
	needle := strings.ToLower(data.Filter.Search)
	var rows []hostRow
	for _, client := range clients {
		row := hostRow{Client: client, Destinations: destinations[client.ID], Exceptions: ruleCounts[client.ID],
			Requests: traffic[client.Address].Requests, Blocks: traffic[client.Address].Denied}
		for _, id := range members[client.ID] {
			row.Groups = append(row.Groups, groups[id])
		}
		row.TLS, row.TLSFrom = hostTLS(client, row.Groups)
		if len(row.Groups) == 0 {
			data.Ungrouped++
		} else if silent.Enabled {
			last := client.LastSeenAt
			if last.IsZero() {
				last = client.CreatedAt
			}
			if row.Silent = last.Before(silentBefore); row.Silent {
				data.Silent++
			}
		}
		if !data.Filter.matches(row, needle) {
			continue
		}
		rows = append(rows, row)
	}

	data.Pager = paginate(len(rows), page, s.conf().UI.PageSize)
	data.Rows = rows[data.Pager.start:data.Pager.end]
	if data.Pager.Page > 1 {
		data.PrevLink = data.Filter.query(data.Pager.Page - 1)
	}
	if data.Pager.Page < data.Pager.Pages {
		data.NextLink = data.Filter.query(data.Pager.Page + 1)
	}
	data.ReturnTo = data.Filter.query(data.Pager.Page)
	return data, nil
}

func (f hostFilter) matches(row hostRow, needle string) bool {
	client := row.Client
	if needle != "" && !strings.Contains(strings.ToLower(client.Address+" "+client.Alias+" "+client.PTR), needle) {
		return false
	}
	switch f.Group {
	case "":
	case "none":
		if len(row.Groups) > 0 {
			return false
		}
	default:
		if !slices.ContainsFunc(row.Groups, func(g store.Group) bool { return strconv.FormatInt(g.ID, 10) == f.Group }) {
			return false
		}
	}
	switch f.TLS {
	case "bump":
		if row.TLS != "bump" && row.TLS != "inherit-bump" {
			return false
		}
	case "splice":
		if row.TLS == "bump" || row.TLS == "inherit-bump" {
			return false
		}
	case "own":
		if client.TLSMode != store.TLSBump && client.TLSMode != store.TLSSplice {
			return false
		}
	}
	return !f.Exceptions || row.Exceptions > 0
}

// hostTLS describes the TLS setting of a host and the group it comes from.
func hostTLS(client store.Client, groups []store.Group) (string, string) {
	switch client.TLSMode {
	case store.TLSBump:
		return "bump", ""
	case store.TLSSplice:
		return "splice", ""
	}
	for _, group := range groups {
		if group.TLSBump {
			return "inherit-bump", group.Name
		}
	}
	return "inherit", ""
}

// destinationCounts counts the distinct destinations every client may
// reach: its own rules and lists and those of its groups. A destination is
// counted like in "what applies": kind, value and port override.
func destinationCounts(policy store.Policy, members map[int64][]int64) map[int64]int {
	presets := make(map[int64][]store.Entry, len(policy.Presets))
	for _, preset := range policy.Presets {
		presets[preset.ID] = preset.Entries
	}
	groups := make(map[int64]store.PolicyTarget, len(policy.Groups))
	for _, group := range policy.Groups {
		groups[group.ID] = group
	}
	counts := make(map[int64]int, len(policy.Clients))
	for _, client := range policy.Clients {
		seen := map[string]struct{}{}
		addTarget := func(target store.PolicyTarget) {
			for _, entry := range target.Entries {
				seen[entryKey(entry)] = struct{}{}
			}
			for _, id := range target.PresetIDs {
				for _, entry := range presets[id] {
					seen[entryKey(entry)] = struct{}{}
				}
			}
		}
		addTarget(client)
		for _, id := range members[client.ID] {
			addTarget(groups[id])
		}
		counts[client.ID] = len(seen)
	}
	return counts
}

func entryKey(entry store.Entry) string {
	return string(entry.Kind) + "|" + entry.Value + "|" + strconv.Itoa(entry.Override.Port) + entry.Override.Protocol
}

// handleBulkMembers adds the selected hosts to a group or removes them.
func (s *Server) handleBulkMembers(w http.ResponseWriter, r *http.Request) {
	back := backTo(r, "/clients")
	clientIDs, err := formIDs(r, "client")
	if err != nil || len(clientIDs) == 0 {
		s.fail(w, r, back, errInvalidInput)
		return
	}
	groupID, err := formID(r, "group_id")
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	add := r.PostFormValue("action") == "add"
	if !add && r.PostFormValue("action") != "remove" {
		s.fail(w, r, back, errInvalidInput)
		return
	}
	ctx := r.Context()
	err = s.applier.Change(ctx, func(q store.Queries) error {
		if _, err := q.GroupByID(ctx, groupID); err != nil {
			return err
		}
		current, err := q.GroupMembers(ctx, groupID)
		if err != nil {
			return err
		}
		isMember := map[int64]bool{}
		for _, member := range current {
			isMember[member.ID] = true
		}
		changed := 0
		for _, clientID := range clientIDs {
			if _, err := q.ClientByID(ctx, clientID); err != nil {
				return err
			}
			switch {
			case add && !isMember[clientID]:
				err = q.AddMember(ctx, groupID, clientID)
			case !add && isMember[clientID]:
				err = q.RemoveMember(ctx, groupID, clientID)
			default:
				continue
			}
			if err != nil {
				return err
			}
			changed++
		}
		action := "group.member.remove"
		if add {
			action = "group.member.add"
		}
		return s.audit(ctx, q, r, action, fmt.Sprintf("group=%d clients=%v changed=%d", groupID, clientIDs, changed))
	})
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	redirect(w, r, back, "saved")
}
