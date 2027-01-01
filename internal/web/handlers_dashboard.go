package web

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"github.com/fromix-de/libgate/i18n"
	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/patchgate/internal/store"
)

// expiringWithin is the horizon of the "expiring rules" tile.
const expiringWithin = 24 * time.Hour

type dashboardPage struct {
	webui.StatsPage
	Totals        store.StatsTotals
	DeniedPercent float64
	ActiveRules   int64
	ExpiringRules int64
	TLSBumped     int64
	TLSSpliced    int64
}

// handleStats shows the statistics page (the former dashboard).
func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	now := s.Now()
	data := dashboardPage{StatsPage: s.NewStatsPage(r, now)}
	if err := s.loadDashboard(r.Context(), s.Renderer.Translator(r), &data, now); err != nil {
		s.ServerError(w, r, err)
		return
	}
	s.Renderer.Render(w, r, http.StatusOK, "stats", "nav.stats", data)
}

func (s *Server) loadDashboard(ctx context.Context, t i18n.Translator, data *dashboardPage, now time.Time) error {
	q := s.store.Q()
	from, to, limit := data.Range.From, data.Range.To, s.conf().Stats.TopN
	var err error
	if data.Totals, err = q.Totals(ctx, from, to); err != nil {
		return err
	}
	data.HasData = data.Totals.Requests > 0
	if data.HasData {
		data.DeniedPercent = webui.Percent(data.Totals.Denied, data.Totals.Requests)
	}
	if data.ActiveRules, data.ExpiringRules, err = q.RuleCounts(ctx, now, now.Add(expiringWithin)); err != nil {
		return err
	}
	if data.TLSBumped, data.TLSSpliced, err = q.TLSCounts(ctx, from, to); err != nil {
		return err
	}
	hours, err := q.Timeline(ctx, from, to)
	if err != nil {
		return err
	}
	// Methods and result codes come from their own table; their whole is
	// the sum of the timeline, which is read from the same table.
	results := s.SetTimeline(&data.StatsPage, hours)

	clients, err := s.clientsByAddress(ctx)
	if err != nil {
		return err
	}
	total := data.Totals.Requests
	topClients, err := q.TopClients(ctx, from, to, store.ByRequests, limit)
	if err != nil {
		return err
	}
	blockedClients, err := q.TopClients(ctx, from, to, store.ByDenied, limit)
	if err != nil {
		return err
	}
	topHosts, err := q.TopHosts(ctx, from, to, store.ByRequests, limit)
	if err != nil {
		return err
	}
	blockedHosts, err := q.TopHosts(ctx, from, to, store.ByDenied, limit)
	if err != nil {
		return err
	}
	codes, err := q.TopResultCodes(ctx, from, to, webui.ShareParts)
	if err != nil {
		return err
	}
	methods, err := q.TopMethods(ctx, from, to, webui.ShareParts)
	if err != nil {
		return err
	}
	data.Lists = []webui.TopList{
		{TitleKey: "dashboard.top_clients", ColumnKey: "dashboard.col_client", ValueKey: "dashboard.col_requests", ShowDeny: true,
			Rows: clientRows(topClients, clients, total, false)},
		{TitleKey: "dashboard.top_hosts", ColumnKey: "dashboard.col_host", ValueKey: "dashboard.col_requests", ShowDeny: true,
			Rows: hostRows(topHosts, total, false)},
		{TitleKey: "dashboard.top_blocked_clients", ColumnKey: "dashboard.col_client", ValueKey: "dashboard.col_denied",
			Rows: clientRows(blockedClients, clients, data.Totals.Denied, true)},
		{TitleKey: "dashboard.top_blocked_hosts", ColumnKey: "dashboard.col_host", ValueKey: "dashboard.col_denied",
			Rows: hostRows(blockedHosts, data.Totals.Denied, true)},
	}
	data.Shares = []webui.ShareBar{
		webui.MakeShare("dashboard.share_result", "dashboard.share_result_sub", []webui.SharePart{
			{Label: "dashboard.allowed", Value: total - data.Totals.Denied, Class: "c1"},
			{Label: "dashboard.denied", Value: data.Totals.Denied, Class: "c2"},
		}),
		webui.MakeShare("dashboard.share_tls", "dashboard.share_tls_sub", []webui.SharePart{
			{Label: "dashboard.tls_bumped", Value: data.TLSBumped, Class: "tls"},
			{Label: "dashboard.tls_spliced", Value: data.TLSSpliced, Class: "other"},
		}),
		webui.MakeShare("dashboard.methods", "dashboard.share_top_sub", webui.TopParts(methods, results)).WithInfo(explainCounts(t, methods, explainMethod)),
		webui.MakeShare("dashboard.result_codes", "dashboard.share_top_sub", webui.TopParts(codes, results)).WithInfo(explainCounts(t, codes, explainCode)),
	}
	return nil
}

func (s *Server) clientsByAddress(ctx context.Context) (map[string]store.Client, error) {
	clients, err := s.store.Q().ListClients(ctx)
	if err != nil {
		return nil, err
	}
	byAddress := make(map[string]store.Client, len(clients))
	for _, client := range clients {
		byAddress[client.Address] = client
	}
	return byAddress, nil
}

// logLink returns a link to the log view filtered like the row.
func logLink(deniedOnly bool, values url.Values) string {
	if !deniedOnly {
		values.Set("show", "all")
	}
	return "/log?" + values.Encode()
}

func clientRows(counts []store.StatsCount, clients map[string]store.Client, total int64, denied bool) []webui.StatRow {
	rows := webui.RankedRows(counts, total, denied)
	for index, count := range counts {
		row := &rows[index]
		row.Name = count.Key
		if client, ok := clients[count.Key]; ok && client.DisplayName() != count.Key {
			row.Name, row.Sub = client.DisplayName(), count.Key
		}
		row.Link = logLink(denied, url.Values{"client": {count.Key}})
	}
	return rows
}

func hostRows(counts []store.StatsCount, total int64, denied bool) []webui.StatRow {
	rows := webui.RankedRows(counts, total, denied)
	for index, count := range counts {
		rows[index].Name = count.Key
		rows[index].Link = logLink(denied, url.Values{"q": {count.Key}})
	}
	return rows
}
