package web

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/fromix-de/libgate/validate"
	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/patchgate/internal/ingest"
	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/store"
)

// logFilter is the validated filter of the log view.
type logFilter struct {
	DeniedOnly bool
	ClientIP   string
	Search     string
}

func parseLogFilter(r *http.Request) logFilter {
	query := r.URL.Query()
	filter := logFilter{DeniedOnly: query.Get("show") != "all"}
	if addr, err := validate.IPAddress(query.Get("client")); err == nil {
		filter.ClientIP = addr.String()
	}
	if search, err := validate.Text(query.Get("q"), 200); err == nil {
		filter.Search = search
	}
	return filter
}

// url returns the address of a page or stream with the filter.
func (f logFilter) url(path string) string {
	values := url.Values{}
	if !f.DeniedOnly {
		values.Set("show", "all")
	}
	if f.ClientIP != "" {
		values.Set("client", f.ClientIP)
	}
	if f.Search != "" {
		values.Set("q", f.Search)
	}
	return webui.WithQuery(path, values)
}

func (f logFilter) matches(view ingest.View) bool {
	return (!f.DeniedOnly || view.Denied) && (f.ClientIP == "" || f.ClientIP == view.ClientIP)
}

// logRow is a log entry prepared for display.
type logRow struct {
	ingest.View
	Approvable      bool
	Decision        string // of an approvable row, "" while it is open
	DefaultWildcard string
	DefaultTTL      string
	ReturnTo        string
}

type rowContext struct {
	Page webui.Page
	Row  logRow
}

type logPage struct {
	Filter   logFilter
	Rows     []logRow
	LiveURL  string // stream of new entries
	OlderURL string // page with older entries, if there are any
	Live     bool
	MaxRows  int
	Tabs     logTabCounts
	// Hosts are the known hosts for the host filter; FilterHostKnown tells
	// whether the filtered address is one of them.
	Hosts           []store.Client
	FilterHostKnown bool
}

// logTabCounts are the numbers shown on the tabs of the log pages.
type logTabCounts struct {
	Open    int
	Ignored int
}

// logTabs counts the undecided destinations and the ignore entries.
func (s *Server) logTabs(ctx context.Context) (logTabCounts, error) {
	items, _, err := s.loadUndecided(ctx, "")
	if err != nil {
		return logTabCounts{}, err
	}
	ignored, err := s.store.Q().ListIgnored(ctx)
	if err != nil {
		return logTabCounts{}, err
	}
	return logTabCounts{Open: len(items), Ignored: len(ignored)}, nil
}

// URLParts splits the URL around the host name so that the page can
// emphasise it. Host is empty when the URL does not contain the host.
func (r logRow) URLParts() (parts struct{ Before, Host, After string }) {
	if r.Host != "" {
		if i := strings.Index(r.URL, r.Host); i >= 0 {
			parts.Before, parts.Host, parts.After = r.URL[:i], r.Host, r.URL[i+len(r.Host):]
			return parts
		}
	}
	parts.Before = r.URL
	return parts
}

func (s *Server) handleLog(w http.ResponseWriter, r *http.Request) {
	filter := parseLogFilter(r)
	before := webui.QueryID(r, "before")
	entries, err := s.store.Q().ListLogEntries(r.Context(), store.LogFilter{
		DeniedOnly: filter.DeniedOnly, ClientIP: filter.ClientIP, Search: filter.Search,
		BeforeID: before, Limit: s.conf().UI.PageSize,
	})
	if err != nil {
		s.ServerError(w, r, err)
		return
	}
	views, err := s.enrich(r.Context(), entries)
	if err != nil {
		s.ServerError(w, r, err)
		return
	}
	data := logPage{Filter: filter, LiveURL: filter.url("/events"), Live: before == 0 && filter.Search == "", MaxRows: s.conf().UI.LiveRows}
	if data.Tabs, err = s.logTabs(r.Context()); err != nil {
		s.ServerError(w, r, err)
		return
	}
	if data.Hosts, err = s.store.Q().ListClients(r.Context()); err != nil {
		s.ServerError(w, r, err)
		return
	}
	for _, host := range data.Hosts {
		if host.Address == filter.ClientIP {
			data.FilterHostKnown = true
		}
	}
	if data.Rows, err = s.newLogRows(r.Context(), views, filter.url("/log")); err != nil {
		s.ServerError(w, r, err)
		return
	}
	if len(entries) == s.conf().UI.PageSize {
		data.OlderURL = webui.WithParam(filter.url("/log"), "before", strconv.FormatInt(entries[len(entries)-1].ID, 10))
	}
	s.Renderer.Render(w, r, http.StatusOK, "log", "nav.log", data)
}

// enrich adds client names to stored entries.
func (s *Server) enrich(ctx context.Context, entries []store.LogEntry) ([]ingest.View, error) {
	byAddress, err := s.clientsByAddress(ctx)
	if err != nil {
		return nil, err
	}
	views := make([]ingest.View, 0, len(entries))
	for _, entry := range entries {
		view := ingest.View{LogEntry: entry, ClientName: entry.ClientIP}
		if client, ok := byAddress[entry.ClientIP]; ok {
			view.ClientID, view.ClientName = client.ID, client.DisplayName()
		}
		views = append(views, view)
	}
	return views, nil
}

// newLogRows prepares entries for display, the blocked ones with what was
// decided about them since.
func (s *Server) newLogRows(ctx context.Context, views []ingest.View, returnTo string) ([]logRow, error) {
	rows := make([]logRow, 0, len(views))
	var decided *decisions // read only if a row needs it
	for _, view := range views {
		row := s.newLogRow(view, returnTo)
		if row.Approvable {
			if decided == nil {
				d, err := s.loadDecisions(ctx)
				if err != nil {
					return nil, err
				}
				decided = &d
			}
			row.Decision = decided.of(view.LogEntry)
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func (s *Server) newLogRow(view ingest.View, returnTo string) logRow {
	row := logRow{View: view, Approvable: view.Denied && view.Host != "", DefaultTTL: s.DefaultTTLValue(), ReturnTo: returnTo}
	if wildcard, ok := rule.DefaultWildcard(view.Host); ok {
		row.DefaultWildcard = wildcard
	}
	return row
}

// handleEvents streams new log rows as server-sent events.
func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	filter := parseLogFilter(r)
	returnTo := filter.url("/log")
	page := s.Renderer.Page(r, "nav.log", nil)
	webui.Stream(s.Server, w, r, s.broker, func(ctx context.Context, message *strings.Builder, views []ingest.View) error {
		return s.writeRows(ctx, message, page, views, filter, returnTo)
	})
}

func (s *Server) writeRows(ctx context.Context, message *strings.Builder, page webui.Page, views []ingest.View, filter logFilter, returnTo string) error {
	var shown []ingest.View
	for _, view := range views {
		if filter.matches(view) {
			shown = append(shown, view)
		}
	}
	rows, err := s.newLogRows(ctx, shown, returnTo)
	if err != nil {
		return err
	}
	for _, row := range rows {
		html, err := s.Renderer.Fragment("log", "logrow", rowContext{Page: page, Row: row})
		if err != nil {
			return err
		}
		webui.WriteEvent(message, html)
	}
	return nil
}
