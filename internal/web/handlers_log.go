package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/fromix-de/patchgate/internal/events"
	"github.com/fromix-de/patchgate/internal/ingest"
	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/store"
	"github.com/fromix-de/patchgate/internal/validate"
)

// logFilter is the validated filter of the log view.
type logFilter struct {
	DeniedOnly bool
	ClientIP   string
	Search     string
	// Compact selects the short rows of the overview, which leave out
	// ignored destinations unless ShowIgnored is set.
	Compact     bool
	ShowIgnored bool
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
	filter.Compact = query.Get("view") == "compact"
	filter.ShowIgnored = query.Get("ignored") == "show"
	return filter
}

// query returns the filter as URL query string (without "?").
func (f logFilter) query() string {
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
	if f.Compact {
		values.Set("view", "compact")
	}
	if f.ShowIgnored {
		values.Set("ignored", "show")
	}
	return values.Encode()
}

func (f logFilter) matches(view ingest.View) bool {
	return (!f.DeniedOnly || view.Denied) && (f.ClientIP == "" || f.ClientIP == view.ClientIP)
}

// logRow is a log entry prepared for display.
type logRow struct {
	ingest.View
	Approvable      bool
	DefaultWildcard string
	DefaultTTL      string
	ReturnTo        string
}

type rowContext struct {
	Page Page
	Row  logRow
}

type logPage struct {
	Filter      logFilter
	FilterQuery string
	Rows        []logRow
	NextBefore  int64
	Live        bool
	MaxRows     int
	Tabs        logTabCounts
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
	before := queryID(r, "before")
	entries, err := s.store.Q().ListLogEntries(r.Context(), store.LogFilter{
		DeniedOnly: filter.DeniedOnly, ClientIP: filter.ClientIP, Search: filter.Search,
		BeforeID: before, Limit: s.conf().UI.PageSize,
	})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	views, err := s.enrich(r.Context(), entries)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	returnTo := "/log"
	if query := filter.query(); query != "" {
		returnTo += "?" + query
	}
	data := logPage{Filter: filter, FilterQuery: filter.query(), Live: before == 0 && filter.Search == "", MaxRows: s.conf().UI.LiveRows}
	if data.Tabs, err = s.logTabs(r.Context()); err != nil {
		s.serverError(w, r, err)
		return
	}
	if data.Hosts, err = s.store.Q().ListClients(r.Context()); err != nil {
		s.serverError(w, r, err)
		return
	}
	for _, host := range data.Hosts {
		if host.Address == filter.ClientIP {
			data.FilterHostKnown = true
		}
	}
	for _, view := range views {
		data.Rows = append(data.Rows, s.newLogRow(view, returnTo))
	}
	if len(entries) == s.conf().UI.PageSize {
		data.NextBefore = entries[len(entries)-1].ID
	}
	s.renderer.render(w, r, http.StatusOK, "log", "nav.log", data)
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

func (s *Server) newLogRow(view ingest.View, returnTo string) logRow {
	row := logRow{View: view, Approvable: view.Denied && view.Host != "", DefaultTTL: s.defaultTTLValue(), ReturnTo: returnTo}
	if wildcard, ok := rule.DefaultWildcard(view.Host); ok {
		row.DefaultWildcard = wildcard
	}
	return row
}

// handleEvents streams new log rows as server-sent events.
func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	updates, unsubscribe, err := s.broker.Subscribe()
	if errors.Is(err, events.ErrTooManySubscribers) {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	defer unsubscribe()
	filter := parseLogFilter(r)
	returnTo := "/log"
	if query := filter.query(); query != "" {
		returnTo += "?" + query
	}
	page := s.renderer.page(r, "nav.log", nil)
	template := "logrow"
	if filter.Compact {
		template = "blockrow"
		returnTo = "/"
	}
	controller := http.NewResponseController(w)
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	// Send the headers at once, so that the browser sees the stream as open
	// before the first row or keepalive.
	if err := controller.Flush(); err != nil {
		return
	}
	heartbeat := time.NewTicker(s.conf().HTTP.EventHeartbeat)
	defer heartbeat.Stop()
	for {
		var message strings.Builder
		select {
		case <-r.Context().Done():
			return
		case <-s.closing:
			return
		case <-heartbeat.C:
			message.WriteString(": keepalive\n\n")
		case views := <-updates:
			if err := s.writeRows(r.Context(), &message, template, page, views, filter, returnTo); err != nil {
				s.logger.Error("rendering live row failed", "error", err)
				return
			}
		}
		if message.Len() == 0 {
			continue
		}
		if err := s.sendEvent(controller, w, message.String()); err != nil {
			return
		}
	}
}

func (s *Server) writeRows(ctx context.Context, message *strings.Builder, template string, page Page, views []ingest.View,
	filter logFilter, returnTo string) error {
	var ignore *ignoreIndex
	for _, view := range views {
		if !filter.matches(view) {
			continue
		}
		if filter.Compact && !filter.ShowIgnored {
			if ignore == nil {
				index, err := s.loadIgnoreIndex(ctx)
				if err != nil {
					return err
				}
				ignore = &index
			}
			if ignore.covers(view.LogEntry) {
				continue
			}
		}
		html, err := s.renderer.renderRow(template, page, s.newLogRow(view, returnTo))
		if err != nil {
			return err
		}
		message.WriteString("event: log\n")
		for _, line := range strings.Split(strings.TrimSpace(html), "\n") {
			message.WriteString("data: ")
			message.WriteString(strings.TrimRight(line, "\r"))
			message.WriteByte('\n')
		}
		message.WriteByte('\n')
	}
	return nil
}

func (s *Server) sendEvent(controller *http.ResponseController, w http.ResponseWriter, message string) error {
	if err := controller.SetWriteDeadline(time.Now().Add(s.conf().HTTP.WriteTimeout)); err != nil {
		return err
	}
	if _, err := w.Write([]byte(message)); err != nil {
		return err
	}
	return controller.Flush()
}
