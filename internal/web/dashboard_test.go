package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fromix-de/patchgate/internal/config"
	"github.com/fromix-de/patchgate/internal/i18n"
	"github.com/fromix-de/patchgate/internal/settings"
	"github.com/fromix-de/patchgate/internal/store"
)

func TestStatisticsPage(t *testing.T) {
	env := newTestEnv(t)
	now := time.Now()
	if err := env.store.Q().AddStats(context.Background(), []store.LogEntry{
		{Time: now, ClientIP: "10.0.0.5", ResultCode: "TCP_DENIED", Method: "CONNECT", Host: "deb.debian.org", Denied: true},
		{Time: now, ClientIP: "10.0.0.6", ResultCode: "TCP_TUNNEL", Method: "CONNECT", Host: "allowed.example"},
	}); err != nil {
		t.Fatal(err)
	}
	response := env.do(t, http.MethodGet, "/stats", &env.viewer, nil, nil)
	if response.Code != http.StatusOK {
		t.Fatalf("GET /stats: %d %s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	for _, want := range []string{
		"Hosts with most requests", "deb.debian.org", "allowed.example", "TCP_DENIED",
		`href="/log?client=10.0.0.5"`, `href="/log?q=deb.debian.org"`, `class="series-chart"`, "50.0 %", "Allowed or blocked", `class="share-bar"`, `class="toplist"`, `data-timeline`, `data-stats-part="kpis"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("dashboard misses %q", want)
		}
	}
	if strings.Contains(body, "Invalid period") {
		t.Error("default range reported as invalid")
	}

	for _, query := range []string{"range=5", "from=2026-01-10&to=2026-01-01", "from=x&to=y", "from=2020-01-01&to=2026-01-01"} {
		response := env.do(t, http.MethodGet, "/stats?"+query, &env.viewer, nil, nil)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Invalid period") {
			t.Errorf("%s: %d, invalid range not reported", query, response.Code)
		}
	}
	if response := env.do(t, http.MethodGet, "/stats?range=168", &env.viewer, nil, nil); response.Code != http.StatusOK ||
		!strings.Contains(response.Body.String(), "per day") {
		t.Errorf("range=168: %d, expected daily timeline", response.Code)
	}
}

func TestStatsRanges(t *testing.T) {
	cfg := config.Defaults()
	cfg.UI.Timezone = "UTC"
	live, err := settings.NewLive(cfg, settings.FromConfig(cfg))
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{cfg: cfg, live: live, renderer: &Renderer{live: live}}
	now := time.Date(2026, 12, 5, 14, 37, 0, 0, time.UTC)

	period, ok := server.parseStatsRange(url.Values{}, now)
	if !ok || period.Hours != 24 || period.Daily ||
		!period.To.Equal(time.Date(2026, 12, 5, 15, 0, 0, 0, time.UTC)) || period.To.Sub(period.From) != 24*time.Hour {
		t.Fatalf("default range = %+v", period)
	}
	period, ok = server.parseStatsRange(url.Values{"from": {"2026-11-01"}, "to": {"2026-11-30"}}, now)
	if !ok || !period.Daily || !period.From.Equal(time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)) ||
		!period.To.Equal(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("custom range = %+v", period)
	}
	if _, ok := server.parseStatsRange(url.Values{"from": {"2026-12-01"}}, now); ok {
		t.Fatal("range without end accepted")
	}
	hourly, ok := server.parseStatsRange(url.Values{"from": {"2026-12-03T08:00"}, "to": {"2026-12-04T20:00"}}, now)
	if !ok || hourly.Daily || hourly.To.Sub(hourly.From) != 36*time.Hour ||
		!hourly.From.Equal(time.Date(2026, 12, 3, 8, 0, 0, 0, time.UTC)) || hourly.FromDate != "2026-12-03" || hourly.ToDate != "2026-12-04" {
		t.Fatalf("hourly range = %+v", hourly)
	}
	for _, bounds := range [][2]string{{"2026-12-03T08:00", "2026-12-03T08:00"}, {"2026-12-03T08:00", "2026-12-03T07:00"}, {"2026-12-03T8", "2026-12-04"}} {
		if _, ok := server.parseStatsRange(url.Values{"from": {bounds[0]}, "to": {bounds[1]}}, now); ok {
			t.Errorf("range %v accepted", bounds)
		}
	}

	allowed, denied := server.buildCharts(period, []store.HourCount{
		{Hour: time.Date(2026, 11, 3, 10, 0, 0, 0, time.UTC), Allowed: 4, Denied: 1},
		{Hour: time.Date(2026, 11, 3, 11, 0, 0, 0, time.UTC), Allowed: 2, Denied: 3},
	})
	if len(allowed.Bars) != 30 || len(denied.Bars) != 30 || allowed.Max != 6 || denied.Max != 4 ||
		allowed.Bars[2].Value != 6 || denied.Bars[2].Value != 4 || allowed.Bars[0].Height != 0 {
		t.Fatalf("charts = %+v / %+v", allowed.Bars[:3], denied.Bars[:3])
	}
	if !slices.Equal(allowed.Ticks, []int64{6, 4, 2, 0}) || allowed.Bars[2].Height != 100 || allowed.Bars[2].Y != 0 {
		t.Fatalf("allowed scale = %v, bar %+v", allowed.Ticks, allowed.Bars[2])
	}
	if got := denied.Bars[2].Height; got < 66.6 || got > 66.7 {
		t.Fatalf("denied bar height = %v, want 2/3 of the chart", got)
	}
	if len(allowed.XLabels) != 5 || allowed.XLabels[0] != "01.11." || allowed.XLabels[4] != "30.11." {
		t.Fatalf("axis labels = %v", allowed.XLabels)
	}
}

func TestChartHelpers(t *testing.T) {
	for largest, want := range map[int64]int64{0: 1, 1: 1, 3: 1, 4: 2, 7: 5, 30: 10, 31: 20, 1420: 500, 12000: 5000} {
		if got := niceStep(largest); got != want {
			t.Errorf("niceStep(%d) = %d, want %d", largest, got, want)
		}
	}
	parts := topParts([]store.StatsCount{
		{Key: "CONNECT", Requests: 50}, {Key: "GET", Requests: 30}, {Key: "POST", Requests: 10},
		{Key: "HEAD", Requests: 5}, {Key: "PUT", Requests: 3},
	}, 100)
	if len(parts) != 5 || parts[4].Label != "dashboard.other" || parts[4].Value != 5 || parts[0].Class != "c1" || !parts[0].Mono {
		t.Fatalf("top parts = %+v", parts)
	}
	share := makeShare("t", "s", parts)
	if share.Total != 100 || share.Parts[1].X != 50 || share.Parts[1].Width != 30 || share.Parts[4].Percent != 5 {
		t.Fatalf("share = %+v", share)
	}
	if empty := makeShare("t", "s", []sharePart{{Value: 0}, {Value: 0}}); len(empty.Parts) != 0 {
		t.Fatalf("empty share has parts: %+v", empty.Parts)
	}
}

func TestNumberFormatting(t *testing.T) {
	catalog, err := i18n.Load("", "de")
	if err != nil {
		t.Fatal(err)
	}
	german, english := catalog.Translator("de"), catalog.Translator("en")
	cases := map[int64]string{0: "0", 999: "999", 1000: "1.000", 1234567: "1.234.567", -12345: "-12.345"}
	for value, want := range cases {
		if got := formatCount(german, value); got != want {
			t.Errorf("formatCount(%d) = %q, want %q", value, got, want)
		}
	}
	if got := formatCount(english, 1234567); got != "1,234,567" {
		t.Errorf("english = %q", got)
	}
	if got := formatPercent(german, 12.345); got != "12,3" {
		t.Errorf("formatPercent = %q", got)
	}
}

func TestStatsSeries(t *testing.T) {
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	zone := time.FixedZone("CET", 3600)
	series := buildSeries(start, start.Add(48*time.Hour), []store.HourCount{
		{Hour: start.Add(5 * time.Hour), Allowed: 4, Denied: 1},
		{Hour: start.Add(47 * time.Hour), Allowed: 2},
		{Hour: start.Add(48 * time.Hour), Allowed: 9},
	}, zone)
	if series.Start != start.Unix() || len(series.Allowed) != 48 || series.Allowed[5] != 4 || series.Denied[5] != 1 ||
		series.Allowed[47] != 2 || len(series.Offsets) != 1 || series.Offsets[0] != [2]int64{start.Unix(), 3600} {
		t.Fatalf("series = %+v", series)
	}

	env := newTestEnv(t)
	if err := env.store.Q().AddStats(context.Background(), []store.LogEntry{
		{Time: time.Now(), ClientIP: "10.0.0.5", ResultCode: "TCP_DENIED", Method: "CONNECT", Host: "deb.debian.org", Denied: true},
	}); err != nil {
		t.Fatal(err)
	}
	response := env.do(t, http.MethodGet, "/stats/series", &env.viewer, nil, nil)
	if response.Code != http.StatusOK || !strings.HasPrefix(response.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("GET /stats/series: %d %s", response.Code, response.Header().Get("Content-Type"))
	}
	var loaded statsSeries
	if err := json.Unmarshal(response.Body.Bytes(), &loaded); err != nil {
		t.Fatal(err)
	}
	hours := env.live.Config().Stats.RetentionDays * 24
	if len(loaded.Denied) != hours || loaded.Denied[hours-1] != 1 || loaded.RetentionHours != hours {
		t.Fatalf("series has %d hours, last denied %d", len(loaded.Denied), loaded.Denied[len(loaded.Denied)-1])
	}
}
