package store

import (
	"context"
	"testing"
	"time"

	"github.com/fromix-de/patchgate/internal/rule"
)

func TestStatsAggregation(t *testing.T) {
	ctx := context.Background()
	db := openTestStore(t)
	q := db.Q()
	base := time.Unix(1_700_000_000, 0).Truncate(time.Hour)
	entry := func(offset time.Duration, client, host string, denied bool) LogEntry {
		code, method := "TCP_TUNNEL", "CONNECT"
		if denied {
			code = "TCP_DENIED"
		}
		return LogEntry{Time: base.Add(offset), ClientIP: client, ResultCode: code, Method: method, Host: host, Denied: denied}
	}
	// Two batches so that the upsert path is exercised.
	if err := q.AddStats(ctx, []LogEntry{
		entry(time.Minute, "203.0.113.1", "a.example", false),
		entry(2*time.Minute, "203.0.113.1", "a.example", false),
		entry(3*time.Minute, "203.0.113.2", "b.example", true),
	}); err != nil {
		t.Fatal(err)
	}
	if err := q.AddStats(ctx, []LogEntry{
		entry(4*time.Minute, "203.0.113.1", "a.example", false),
		entry(time.Hour+time.Minute, "203.0.113.2", "b.example", true),
		entry(time.Hour+2*time.Minute, "203.0.113.2", "", true),
		entry(5*time.Hour, "203.0.113.3", "late.example", false),
	}); err != nil {
		t.Fatal(err)
	}

	from, to := base.Add(30*time.Minute), base.Add(2*time.Hour) // widened to [base, base+2h)
	totals, err := q.Totals(ctx, from, to)
	if err != nil {
		t.Fatal(err)
	}
	if totals != (StatsTotals{Requests: 6, Denied: 3, Clients: 2, Hosts: 2}) {
		t.Fatalf("totals = %+v", totals)
	}

	clients, err := q.TopClients(ctx, from, to, ByRequests, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(clients) != 2 || clients[0] != (StatsCount{Key: "203.0.113.1", Requests: 3}) ||
		clients[1] != (StatsCount{Key: "203.0.113.2", Requests: 3, Denied: 3}) {
		t.Fatalf("top clients = %+v", clients)
	}
	blocked, err := q.TopClients(ctx, from, to, ByDenied, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(blocked) != 1 || blocked[0].Key != "203.0.113.2" {
		t.Fatalf("blocked clients = %+v", blocked)
	}
	hosts, err := q.TopHosts(ctx, from, to, ByDenied, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 1 || hosts[0] != (StatsCount{Key: "b.example", Requests: 2, Denied: 2}) {
		t.Fatalf("blocked hosts = %+v", hosts)
	}
	codes, err := q.TopResultCodes(ctx, from, to, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != 2 || codes[0].Requests != 3 || codes[1].Requests != 3 {
		t.Fatalf("result codes = %+v", codes)
	}
	timeline, err := q.Timeline(ctx, from, to)
	if err != nil {
		t.Fatal(err)
	}
	if len(timeline) != 2 || timeline[0] != (HourCount{Hour: base, Allowed: 3, Denied: 1}) ||
		timeline[1] != (HourCount{Hour: base.Add(time.Hour), Denied: 2}) {
		t.Fatalf("timeline = %+v", timeline)
	}

	removed, err := q.DeleteStatsBefore(ctx, base.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if removed != 4 { // 2 traffic rows + 2 result rows of the first hour
		t.Fatalf("removed = %d", removed)
	}
	if totals, err = q.Totals(ctx, base, base.Add(24*time.Hour)); err != nil || totals.Requests != 3 {
		t.Fatalf("totals after prune = %+v, %v", totals, err)
	}
}

func TestRuleCounts(t *testing.T) {
	ctx := context.Background()
	db := openTestStore(t)
	q := db.Q()
	now := time.Unix(1_700_000_000, 0)
	clientID, err := q.CreateClient(ctx, "203.0.113.5", "", now)
	if err != nil {
		t.Fatal(err)
	}
	for index, expires := range []time.Time{{}, now.Add(time.Hour), now.Add(48 * time.Hour), now.Add(-time.Minute)} {
		value := []string{"a.example", "b.example", "c.example", "d.example"}[index]
		if _, err := q.PutRule(ctx, ClientTarget(clientID), "domain", value, rule.Override{}, false, expires, "test", now); err != nil {
			t.Fatal(err)
		}
	}
	active, expiring, err := q.RuleCounts(ctx, now, now.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if active != 3 || expiring != 1 {
		t.Fatalf("active=%d expiring=%d", active, expiring)
	}
}

// TestStatsSkipTLSStepRecords checks that Squid's extra NONE_NONE/200
// CONNECT line of a TLS step is not counted next to the real outcome.
func TestStatsSkipTLSStepRecords(t *testing.T) {
	ctx := context.Background()
	q := openTestStore(t).Q()
	base := time.Unix(1_700_000_000, 0).Truncate(time.Hour)
	connect := func(code, bumpMode string) LogEntry {
		return LogEntry{Time: base, ClientIP: "203.0.113.1", ResultCode: code, HTTPStatus: 200, Method: "CONNECT",
			Host: "a.example", BumpMode: bumpMode}
	}
	step := connect("NONE_NONE", "splice")
	if !step.TLSStepRecord() || connect("NONE_NONE", "").TLSStepRecord() || connect("TCP_TUNNEL", "splice").TLSStepRecord() {
		t.Fatal("TLSStepRecord classifies wrongly")
	}
	if err := q.AddStats(ctx, []LogEntry{step, connect("TCP_TUNNEL", "splice"), connect("NONE_NONE", "bump")}); err != nil {
		t.Fatal(err)
	}
	totals, err := q.Totals(ctx, base, base.Add(time.Hour))
	if err != nil || totals.Requests != 1 {
		t.Fatalf("totals = %+v, %v", totals, err)
	}
	bumped, spliced, err := q.TLSCounts(ctx, base, base.Add(time.Hour))
	if err != nil || bumped != 0 || spliced != 1 {
		t.Fatalf("tls counts = %d/%d, %v", bumped, spliced, err)
	}
}

// TestDeniedPageCountsOnce checks that the error page Squid delivers inside a
// denied, decrypted connection is not counted as a second blocked request,
// while a request denied by itself is.
func TestDeniedPageCountsOnce(t *testing.T) {
	ctx := context.Background()
	q := openTestStore(t).Q()
	base := time.Unix(1_700_000_000, 0).Truncate(time.Hour)
	entry := func(code string, status int, method, url, errCode string) LogEntry {
		return LogEntry{Time: base, ClientIP: "203.0.113.1", ResultCode: code, HTTPStatus: status, Method: method,
			URL: url, Host: "a.example", Denied: true, BumpMode: "-", ErrCode: errCode}
	}
	connect := entry("TCP_DENIED", 200, "CONNECT", "a.example:443", "ERR_ACCESS_DENIED")
	page := entry("NONE_NONE", 403, "GET", "https://a.example/", "ERR_ACCESS_DENIED")
	inner := entry("TCP_DENIED", 403, "GET", "https://a.example/x", "ERR_ACCESS_DENIED")
	if !page.DeniedFollowUp() || connect.DeniedFollowUp() || inner.DeniedFollowUp() ||
		entry("NONE_NONE", 403, "GET", "http://a.example/", "ERR_ACCESS_DENIED").DeniedFollowUp() {
		t.Fatal("DeniedFollowUp classifies wrongly")
	}
	pairCount := func(want int64) {
		t.Helper()
		pairs, err := q.DeniedPairs(ctx, base)
		if err != nil || len(pairs) != 1 || pairs[0].Count != want {
			t.Fatalf("pairs = %+v, %v, want %d", pairs, err, want)
		}
	}
	// The page alone, its CONNECT being outside the period, is still a block.
	for index, step := range []struct {
		entry LogEntry
		want  int64
	}{{page, 1}, {connect, 1}, {inner, 2}} {
		if _, err := q.InsertLogEntry(ctx, step.entry); err != nil {
			t.Fatal(index, err)
		}
		pairCount(step.want)
	}
	if err := q.AddStats(ctx, []LogEntry{connect, page, inner}); err != nil {
		t.Fatal(err)
	}
	totals, err := q.Totals(ctx, base, base.Add(time.Hour))
	if err != nil || totals.Denied != 2 || totals.Requests != 2 {
		t.Fatalf("totals = %+v, %v", totals, err)
	}
}
