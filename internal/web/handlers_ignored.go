package web

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/fromix-de/libgate/validate"
	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/patchgate/internal/check"
	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/store"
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
	members, err := q.Memberships(ctx, s.Now())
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

// fewNames are the first names of a list and the number of the others.
type fewNames struct {
	Names []string
	More  int
	All   string // every name, for the tooltip
	Link  string // page with all entries, "" for none
}

func few(names []string, link string) fewNames {
	listed := names[:min(len(names), listedMembers)]
	return fewNames{Names: listed, More: len(names) - len(listed), All: strings.Join(names, ", "), Link: link}
}

// FewHosts are the first hosts; the rest is in the log of the destination.
func (u undecided) FewHosts() fewNames {
	return few(u.Hosts, "/log?"+url.Values{"show": {"denied"}, "q": {u.Host}}.Encode())
}

// FewGroups are the first groups of the hosts.
func (u undecided) FewGroups() fewNames { return few(u.Groups, "") }

// loadUndecided returns the blocked destinations of the last day that are
// neither ignored, allowed by now nor marked as done since their last
// request, newest first, and the number of
// blocked requests that were left out because they are ignored. A
// clientIP limits them to the requests of that host.
func (s *Server) loadUndecided(ctx context.Context, clientIP string) ([]undecided, int64, error) {
	q := s.store.Q()
	now := s.Now()
	pairs, err := q.DeniedPairs(ctx, now.Add(-undecidedWindow))
	if err != nil {
		return nil, 0, err
	}
	index, err := s.loadDecisions(ctx)
	if err != nil {
		return nil, 0, err
	}
	dismissed, err := q.DismissedUntil(ctx)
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
		if (clientIP != "" && entry.ClientIP != clientIP) || entry.ID <= dismissed[entry.Host] {
			continue
		}
		if index.covers(entry) {
			ignored += pair.Count
			continue
		}
		client, known := index.clients[entry.ClientIP]
		groupIDs := index.members[client.ID]
		if index.allows(entry) {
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
			if name := groupNames[id]; name != "" && !slices.Contains(item.Groups, name) {
				item.Groups = append(item.Groups, name)
			}
		}
	}
	result := make([]undecided, 0, len(order))
	for _, host := range order {
		result = append(result, *byHost[host])
	}
	sort.SliceStable(result, func(a, b int) bool { return result[a].Last.After(result[b].Last) })
	return result, ignored, nil
}

// decisions answers what was decided about blocked requests by now.
type decisions struct {
	ignoreIndex
	policy store.Policy
	tls    bool
}

func (s *Server) loadDecisions(ctx context.Context) (decisions, error) {
	index, err := s.loadIgnoreIndex(ctx)
	if err != nil {
		return decisions{}, err
	}
	policy, err := s.store.Q().LoadPolicy(ctx, s.Now())
	if err != nil {
		return decisions{}, err
	}
	return decisions{ignoreIndex: index, policy: policy, tls: s.tlsActive()}, nil
}

// allows reports whether a blocked request would pass with the current
// rules, so that it no longer needs a decision.
func (d decisions) allows(entry store.LogEntry) bool {
	request, err := check.Parse(entry.URL)
	if err != nil {
		return false
	}
	client := d.clients[entry.ClientIP]
	subject := check.Subject{Address: entry.ClientIP, ClientID: client.ID, GroupIDs: d.members[client.ID]}
	return check.Evaluate(d.policy, subject, request, d.tls).Allowed
}

// Decisions about a blocked request, shown in the live log in place of the
// buttons.
const (
	decisionAllowed = "allowed"
	decisionIgnored = "ignored"
)

// of returns the decision about a blocked request, "" while it is open. A
// protocol error stays open: the destination is allowed, but only a rule
// without inspection helps.
func (d decisions) of(entry store.LogEntry) string {
	switch {
	case entry.ProtocolError():
		return ""
	case d.allows(entry):
		return decisionAllowed
	case d.covers(entry):
		return decisionIgnored
	}
	return ""
}

type openPage struct {
	Items   []undecided
	Ignored int64
	TTL     string
	Tabs    logTabCounts
	// Client limits the list to one host, "" for all.
	Client string
	Pager  webui.Pager
}

// openLink returns the addresses of the pages of the list for one host, "" for all.
func openLink(client string) func(page int) string {
	values := url.Values{}
	if client != "" {
		values.Set("client", client)
	}
	return func(page int) string { return webui.ListURL("/log/open", values, page) }
}

// handleOpen lists the undecided blocks, optionally of one host.
func (s *Server) handleOpen(w http.ResponseWriter, r *http.Request) {
	data := openPage{Client: webui.QueryAddress(r.URL.Query())}
	items, ignored, err := s.loadUndecided(r.Context(), data.Client)
	if err != nil {
		s.ServerError(w, r, err)
		return
	}
	data.Ignored = ignored
	// The tabs count the destinations of all hosts.
	if data.Tabs, err = s.logTabs(r.Context()); err != nil {
		s.ServerError(w, r, err)
		return
	}
	data.Items, data.Pager = webui.Paginate(r, items, s.conf().UI.PageSize, openLink(data.Client))
	s.Renderer.Render(w, r, http.StatusOK, "logopen", "nav.log", data)
}

type ignoredPage struct {
	Table webui.EditTable
	Tabs  logTabCounts
}

const ignoredHitDays = 7

func (s *Server) handleIgnored(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	index, err := s.loadIgnoreIndex(ctx)
	if err != nil {
		s.ServerError(w, r, err)
		return
	}
	hits, err := s.store.Q().IgnoredHits(ctx, index.entries, index.members, index.clients,
		s.Now().Add(-ignoredHitDays*24*time.Hour))
	if err != nil {
		s.ServerError(w, r, err)
		return
	}
	data := ignoredPage{Table: s.ignoredTable(r, index.entries, hits)}
	if data.Tabs, err = s.logTabs(ctx); err != nil {
		s.ServerError(w, r, err)
		return
	}
	s.Renderer.Render(w, r, http.StatusOK, "ignored", "nav.log", data)
}

// ignoreEntry ignores the destination of a denied request for all hosts,
// one of the host's groups or the host itself (form fields ignore_scope and
// ignore_note). Only domains and wildcards can be ignored.
func (s *Server) ignoreEntry(r *http.Request, entry store.LogEntry, kind rule.Kind, value string) error {
	if kind != rule.Domain && kind != rule.Wildcard {
		return store.ErrInvalidIgnore
	}
	note, err := validate.Text(strings.TrimSpace(r.PostFormValue("ignore_note")), maxNoteLength)
	if err != nil {
		return err
	}
	scope := r.PostFormValue("ignore_scope")
	now := s.Now()
	return s.record(r, "ignore.add", func(ctx context.Context, q store.Queries) (string, error) {
		var target store.Target
		if scope != "all" {
			if target, err = approvalTarget(ctx, q, entry.ClientIP, scope, now); err != nil {
				return "", err
			}
		}
		_, err := q.AddIgnored(ctx, target, kind, value, note, webui.CurrentUser(r).Username, now)
		return fmt.Sprintf("%s %s scope=%s", kind, value, describeTarget(target)), err
	})
}

// handleDismiss marks a blocked destination in "Open" as done up to the
// given request, the newest one shown. A later request to the destination
// makes it open again.
func (s *Server) handleDismiss(w http.ResponseWriter, r *http.Request, id int64) {
	err := s.record(r, "open.dismiss", func(ctx context.Context, q store.Queries) (string, error) {
		entry, err := q.LogEntryByID(ctx, id)
		if err != nil {
			return "", err
		}
		if !entry.Denied || entry.Host == "" {
			return "", webui.ErrInvalidInput
		}
		return entry.Host, q.Dismiss(ctx, entry.Host, entry.ID, webui.CurrentUser(r).Username, s.Now())
	})
	s.Answer(w, r, webui.BackTo(r, "/log/open"), err, "dismissed")
}

// handleDeleteIgnored takes an ignore entry back.
func (s *Server) handleDeleteIgnored(w http.ResponseWriter, r *http.Request, id int64) {
	err := s.record(r, "ignore.delete", func(ctx context.Context, q store.Queries) (string, error) {
		entry, err := q.IgnoredByID(ctx, id)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("%s %s scope=%s", entry.Kind, entry.Value, describeTarget(entry.Target.Target)), q.DeleteIgnored(ctx, id)
	})
	s.Answer(w, r, webui.BackTo(r, "/ignored"), err, "unignored")
}
