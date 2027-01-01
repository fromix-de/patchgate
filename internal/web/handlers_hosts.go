package web

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/patchgate/internal/store"
)

// The host list: a table of all hosts with filters and bulk changes of
// group membership.

// trafficWindow is the period of the traffic columns of the host table and
// the host page.
const trafficWindow = 24 * time.Hour

// TLS filter values of the host table.
var hostTLSFilters = []string{"bump", "splice", "own"}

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

// listedGroups is the number of groups a host row lists.
const listedGroups = 6

// ListedGroups are the first groups of the host.
func (r hostRow) ListedGroups() []store.Group { return r.Groups[:min(len(r.Groups), listedGroups)] }

// MoreGroups is the number of groups the row leaves out.
func (r hostRow) MoreGroups() int { return len(r.Groups) - len(r.ListedGroups()) }

type hostsPage struct {
	Filter     tableFilter
	TLSFilters []string
	Groups     []store.Group
	Rows       []hostRow
	Total      int
	Ungrouped  int
	Silent     int
	Pager      webui.Pager
	Filtered   bool
}

func (s *Server) handleClients(w http.ResponseWriter, r *http.Request) {
	data, err := s.loadHosts(r)
	if err != nil {
		s.ServerError(w, r, err)
		return
	}
	s.Renderer.Render(w, r, http.StatusOK, "clients", "nav.clients", data)
}

func (s *Server) loadHosts(r *http.Request) (hostsPage, error) {
	ctx := r.Context()
	q := s.store.Q()
	filter := parseTableFilter(r.URL.Query(), "group", hostTLSFilters)
	data := hostsPage{Filter: filter, TLSFilters: hostTLSFilters, Filtered: filter != tableFilter{}}
	now := s.Now()
	clients, err := q.ListClients(ctx)
	if err != nil {
		return hostsPage{}, err
	}
	if data.Groups, err = q.ListGroups(ctx); err != nil {
		return hostsPage{}, err
	}
	members, err := q.Memberships(ctx, now)
	if err != nil {
		return hostsPage{}, err
	}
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
		if row.matches(filter) {
			rows = append(rows, row)
		}
	}

	data.Rows, data.Pager = webui.Paginate(r, rows, s.conf().UI.PageSize, filter.link("/clients", "group"))
	return data, nil
}

func (r hostRow) matches(filter tableFilter) bool {
	if !strings.Contains(strings.ToLower(r.Client.Address+" "+r.Client.Alias+" "+r.Client.PTR), strings.ToLower(filter.Search)) {
		return false
	}
	ids := make([]int64, 0, len(r.Groups))
	for _, group := range r.Groups {
		ids = append(ids, group.ID)
	}
	if !filter.matchesMember(ids) || filter.Exceptions && r.Exceptions == 0 {
		return false
	}
	decrypts := r.TLS == "bump" || r.TLS == "inherit-bump"
	switch filter.TLS {
	case "bump":
		return decrypts
	case "splice":
		return !decrypts
	case "own":
		return r.Client.TLSMode != store.TLSInherit
	}
	return true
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
	clientIDs, groupID, add, err := bulkForm(r, "client", "group_id")
	if err == nil {
		err = s.changeMembers(r, groupID, clientIDs, add)
	}
	s.Answer(w, r, webui.BackTo(r, "/clients"), err, "saved")
}

func (s *Server) changeMembers(r *http.Request, groupID int64, clientIDs []int64, add bool) error {
	action := "group.member.remove"
	if add {
		action = "group.member.add"
	}
	return s.change(r, action, func(ctx context.Context, q store.Queries) (string, error) {
		if _, err := q.GroupByID(ctx, groupID); err != nil {
			return "", err
		}
		current, err := q.GroupMembers(ctx, groupID)
		if err != nil {
			return "", err
		}
		changed := 0
		for _, clientID := range clientIDs {
			if _, err := q.ClientByID(ctx, clientID); err != nil {
				return "", err
			}
			if add == slices.ContainsFunc(current, func(member store.Client) bool { return member.ID == clientID }) {
				continue
			}
			if add {
				err = q.AddMember(ctx, groupID, clientID)
			} else {
				err = q.RemoveMember(ctx, groupID, clientID)
			}
			if err != nil {
				return "", err
			}
			changed++
		}
		return fmt.Sprintf("group=%d clients=%v changed=%d", groupID, clientIDs, changed), nil
	})
}
