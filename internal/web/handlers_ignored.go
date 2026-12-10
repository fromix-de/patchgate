package web

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/fromix-de/patchgate/internal/check"
	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/store"
	"github.com/fromix-de/patchgate/internal/validate"
)

// undecidedWindow is how far back blocked requests count as undecided.
const undecidedWindow = 24 * time.Hour

// ignoreIndex answers whether a log entry is covered by an ignore entry.
type ignoreIndex struct {
	entries []store.Ignored
	members map[int64][]int64
	clients map[string]store.Client
}

func (s *Server) loadIgnoreIndex(ctx context.Context) (ignoreIndex, error) {
	q := s.store.Q()
	entries, err := q.ListIgnored(ctx)
	if err != nil {
		return ignoreIndex{}, err
	}
	members, err := q.Memberships(ctx)
	if err != nil {
		return ignoreIndex{}, err
	}
	clients, err := s.clientsByAddress(ctx)
	if err != nil {
		return ignoreIndex{}, err
	}
	return ignoreIndex{entries: entries, members: members, clients: clients}, nil
}

func (i ignoreIndex) covers(entry store.LogEntry) bool {
	if entry.Host == "" || len(i.entries) == 0 {
		return false
	}
	client := i.clients[entry.ClientIP]
	for _, ignored := range i.entries {
		if ignored.Matches(client.ID, i.members[client.ID], entry.Host) {
			return true
		}
	}
	return false
}

// undecided is a blocked destination that is neither allowed nor ignored,
// with all hosts that asked for it.
type undecided struct {
	Host    string
	Hosts   []string // display names
	Hits    int64
	Last    time.Time
	EntryID int64 // newest blocked request, the base of the approval
	Groups  []string
	// NoGroup is set when one of the hosts is in no group.
	NoGroup bool
}

// loadUndecided returns the blocked destinations of the last day that are
// neither ignored nor allowed by now, newest first, and the number of
// blocked requests that were left out because they are ignored. A
// clientIP limits them to the requests of that host.
func (s *Server) loadUndecided(ctx context.Context, clientIP string) ([]undecided, int64, error) {
	q := s.store.Q()
	now := s.now()
	pairs, err := q.DeniedPairs(ctx, now.Add(-undecidedWindow))
	if err != nil {
		return nil, 0, err
	}
	index, err := s.loadIgnoreIndex(ctx)
	if err != nil {
		return nil, 0, err
	}
	policy, err := q.LoadPolicy(ctx, now)
	if err != nil {
		return nil, 0, err
	}
	groups, err := q.ListGroups(ctx)
	if err != nil {
		return nil, 0, err
	}
	groupNames := make(map[int64]string, len(groups))
	for _, group := range groups {
		groupNames[group.ID] = group.Name
	}
	byHost := map[string]*undecided{}
	var order []string
	var ignored int64
	for _, pair := range pairs {
		entry := pair.Latest
		if clientIP != "" && entry.ClientIP != clientIP {
			continue
		}
		if index.covers(entry) {
			ignored += pair.Count
			continue
		}
		client, known := index.clients[entry.ClientIP]
		groupIDs := index.members[client.ID]
		if allowedNow(policy, entry, client.ID, groupIDs, s.tlsActive()) {
			continue
		}
		item, ok := byHost[entry.Host]
		if !ok {
			item = &undecided{Host: entry.Host, EntryID: entry.ID, Last: entry.Time}
			byHost[entry.Host] = item
			order = append(order, entry.Host)
		}
		name := entry.ClientIP
		if known {
			name = client.DisplayName()
		}
		item.Hosts = append(item.Hosts, name)
		item.Hits += pair.Count
		if entry.Time.After(item.Last) {
			item.Last, item.EntryID = entry.Time, entry.ID
		}
		if len(groupIDs) == 0 {
			item.NoGroup = true
		}
		for _, id := range groupIDs {
			item.Groups = appendUnique(item.Groups, groupNames[id])
		}
	}
	result := make([]undecided, 0, len(order))
	for _, host := range order {
		result = append(result, *byHost[host])
	}
	sort.SliceStable(result, func(a, b int) bool { return result[a].Last.After(result[b].Last) })
	return result, ignored, nil
}

// allowedNow reports whether a blocked request would pass with the current
// rules, so that it no longer needs a decision.
func allowedNow(policy store.Policy, entry store.LogEntry, clientID int64, groupIDs []int64, tls bool) bool {
	request, err := check.Parse(entry.URL)
	if err != nil {
		return false
	}
	subject := check.Subject{Address: entry.ClientIP, ClientID: clientID, GroupIDs: groupIDs}
	return check.Evaluate(policy, subject, request, tls).Allowed
}

func appendUnique(list []string, value string) []string {
	if value == "" {
		return list
	}
	for _, existing := range list {
		if existing == value {
			return list
		}
	}
	return append(list, value)
}

type openPage struct {
	Items   []undecided
	Ignored int64
	TTL     string
	Tabs    logTabCounts
	// Client limits the list to one host, "" for all.
	Client string
}

// ReturnTo is the address of the list itself, with the host filter.
func (p openPage) ReturnTo() string {
	if p.Client == "" {
		return "/log/open"
	}
	return "/log/open?client=" + p.Client
}

// handleOpen lists the undecided blocks, optionally of one host.
func (s *Server) handleOpen(w http.ResponseWriter, r *http.Request) {
	client := ""
	if address, err := validate.IPAddress(r.URL.Query().Get("client")); err == nil {
		client = address.String()
	}
	items, ignored, err := s.loadUndecided(r.Context(), client)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	// The tabs count the destinations of all hosts.
	tabs, err := s.logTabs(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.renderer.render(w, r, http.StatusOK, "logopen", "nav.log", openPage{Items: items, Ignored: ignored, Client: client, Tabs: tabs})
}

// ignoredRow is an ignore entry with its recent hits.
type ignoredRow struct {
	store.Ignored
	Hits int64
}

type ignoredPage struct {
	Rows []ignoredRow
	Days int
	Tabs logTabCounts
}

const ignoredHitDays = 7

func (s *Server) handleIgnored(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	index, err := s.loadIgnoreIndex(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	hits, err := s.store.Q().IgnoredHits(ctx, index.entries, index.members, index.clients,
		s.now().Add(-ignoredHitDays*24*time.Hour))
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	data := ignoredPage{Days: ignoredHitDays}
	if data.Tabs, err = s.logTabs(ctx); err != nil {
		s.serverError(w, r, err)
		return
	}
	for _, entry := range index.entries {
		data.Rows = append(data.Rows, ignoredRow{Ignored: entry, Hits: hits[entry.ID]})
	}
	s.renderer.render(w, r, http.StatusOK, "ignored", "nav.log", data)
}

// ignoreEntry ignores the destination of a denied request for all hosts,
// one of the host's groups or the host itself (form fields ignore_scope and
// ignore_note). Only domains and wildcards can be ignored.
func (s *Server) ignoreEntry(r *http.Request, entry store.LogEntry, kind rule.Kind, value string) error {
	if kind != rule.Domain && kind != rule.Wildcard {
		return store.ErrInvalidIgnore
	}
	note, err := validate.Text(strings.TrimSpace(r.PostFormValue("ignore_note")), 200)
	if err != nil {
		return err
	}
	scope := r.PostFormValue("ignore_scope")
	ctx := r.Context()
	now := s.now()
	return s.store.InTx(ctx, func(q store.Queries) error {
		var target store.Target
		if scope != "all" {
			clientID, err := ensureClient(ctx, q, entry.ClientIP, now)
			if err != nil {
				return err
			}
			if target, err = approvalTarget(ctx, q, clientID, scope); err != nil {
				return err
			}
		}
		if _, err := q.AddIgnored(ctx, target, kind, value, note, currentUser(r).Username, now); err != nil {
			return err
		}
		return s.audit(ctx, q, r, "ignore.add", fmt.Sprintf("%s %s scope=%s", kind, value, describeScope(target)))
	})
}

func describeScope(target store.Target) string {
	switch {
	case target.ClientID > 0:
		return fmt.Sprintf("client=%d", target.ClientID)
	case target.GroupID > 0:
		return fmt.Sprintf("group=%d", target.GroupID)
	}
	return "all"
}

// handleDeleteIgnored takes an ignore entry back.
func (s *Server) handleDeleteIgnored(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.NotFound(w, r)
		return
	}
	back := backTo(r, "/ignored")
	ctx := r.Context()
	err := s.store.InTx(ctx, func(q store.Queries) error {
		entry, err := q.IgnoredByID(ctx, id)
		if err != nil {
			return err
		}
		if err := q.DeleteIgnored(ctx, id); err != nil {
			return err
		}
		return s.audit(ctx, q, r, "ignore.delete", fmt.Sprintf("%s %s scope=%s", entry.Kind, entry.Value, describeScope(entry.Target.Target)))
	})
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	redirect(w, r, back, "unignored")
}
