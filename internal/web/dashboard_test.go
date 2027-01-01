package web

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/fromix-de/patchgate/internal/store"
)

func TestStatisticsPage(t *testing.T) {
	env := newTestEnv(t)
	now := time.Now()
	if err := env.store.Q().AddStats(context.Background(), []store.LogEntry{
		{Time: now, ClientIP: "203.0.113.5", ResultCode: "TCP_DENIED", Method: "CONNECT", Host: "deb.debian.org", Denied: true},
		{Time: now, ClientIP: "203.0.113.6", ResultCode: "TCP_TUNNEL", Method: "CONNECT", Host: "allowed.example"},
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
		`href="/log?client=203.0.113.5"`, `href="/log?q=deb.debian.org"`, `class="series-chart"`, "50.0 %", "Allowed or blocked", `class="share-bar"`, `class="toplist"`, `data-timeline`, `data-stats-part="kpis"`,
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

func TestStatsSeries(t *testing.T) {
	env := newTestEnv(t)
	if err := env.store.Q().AddStats(context.Background(), []store.LogEntry{
		{Time: time.Now(), ClientIP: "203.0.113.5", ResultCode: "TCP_DENIED", Method: "CONNECT", Host: "deb.debian.org", Denied: true},
	}); err != nil {
		t.Fatal(err)
	}
	response := env.do(t, http.MethodGet, "/stats/series", &env.viewer, nil, nil)
	if response.Code != http.StatusOK || !strings.HasPrefix(response.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("GET /stats/series: %d %s", response.Code, response.Header().Get("Content-Type"))
	}
	var loaded struct {
		Denied         []int64
		RetentionHours int `json:"retention_hours"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &loaded); err != nil {
		t.Fatal(err)
	}
	hours := env.live.Config().Stats.RetentionDays * 24
	if len(loaded.Denied) != hours || loaded.Denied[hours-1] != 1 || loaded.RetentionHours != hours {
		t.Fatalf("series has %d hours, last denied %d", len(loaded.Denied), loaded.Denied[len(loaded.Denied)-1])
	}
}
