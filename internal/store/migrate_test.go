package store

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/fromix-de/patchgate/internal/rule"
)

// TestMigrationToTLSKeepsData builds a version 2 database with rules and
// preset entries and checks that migration 3 keeps them.
func TestMigrationToTLSKeepsData(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "v2.db")
	raw, err := sql.Open("sqlite", path+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"migrations/0001_init.sql", "migrations/0002_stats.sql"} {
		script, err := migrationFiles.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := raw.ExecContext(ctx, string(script)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	for _, statement := range []string{
		"INSERT INTO clients (id, address, created_at) VALUES (1, '10.0.0.5', 1)",
		"INSERT INTO groups (id, name, created_at) VALUES (2, 'servers', 1)",
		"INSERT INTO rules (client_id, kind, value, expires_at, created_by, created_at) VALUES (1, 'domain', 'a.example', NULL, 'x', 1)",
		"INSERT INTO rules (group_id, kind, value, expires_at, created_by, created_at) VALUES (2, 'url', 'http://b.example/c', 4102444800, 'x', 1)",
		"INSERT INTO presets (id, name, created_at, updated_at) VALUES (3, 'p', 1, 1)",
		"INSERT INTO preset_rules (preset_id, kind, value, note) VALUES (3, 'wildcard', '.c.example', 'n')",
		"INSERT INTO stats_results (hour, result_code, method, denied, requests) VALUES (3600, 'TCP_DENIED', 'CONNECT', 1, 7)",
		"PRAGMA user_version = 2",
	} {
		if _, err := raw.ExecContext(ctx, statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}

	db, err := Open(ctx, path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	policy, err := db.Q().LoadPolicy(ctx, time.Unix(1000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if len(policy.Clients) != 1 || len(policy.Clients[0].Entries) != 1 || policy.Clients[0].Entries[0].Value != "a.example" {
		t.Errorf("client rules = %+v", policy.Clients)
	}
	rules, err := db.Q().ListRules(ctx, RuleFilter{GroupID: 2}, time.Unix(1000, 0))
	if err != nil || len(rules) != 1 || rules[0].Kind != rule.URL || rules[0].ExpiresAt.Unix() != 4102444800 {
		t.Errorf("group rules = %+v, %v", rules, err)
	}
	entries, err := db.Q().PresetRules(ctx, 3)
	if err != nil || len(entries) != 1 || entries[0].Note != "n" {
		t.Errorf("preset rules = %+v, %v", entries, err)
	}
	totals, err := db.Q().Totals(ctx, time.Unix(0, 0), time.Unix(7200, 0))
	if err != nil {
		t.Fatal(err)
	}
	codes, err := db.Q().TopResultCodes(ctx, time.Unix(0, 0), time.Unix(7200, 0), 5)
	if err != nil || len(codes) != 1 || codes[0].Requests != 7 {
		t.Errorf("result stats = %+v, %v (totals %+v)", codes, err, totals)
	}
	var problems int
	if err := db.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM pragma_foreign_key_check").Scan(&problems); err != nil || problems != 0 {
		t.Errorf("foreign key problems = %d, %v", problems, err)
	}
}

// TestMigrationRemovesTLSStepStats builds a version 3 database whose
// statistics still count Squid's extra TLS step lines and checks that
// migration 4 removes exactly those counts.
func TestMigrationRemovesTLSStepStats(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "v3.db")
	raw, err := sql.Open("sqlite", path+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"migrations/0001_init.sql", "migrations/0002_stats.sql", "migrations/0003_tls.sql"} {
		script, err := migrationFiles.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := raw.ExecContext(ctx, string(script)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	const logInsert = `INSERT INTO log_entries (ts_ms, elapsed_ms, client_ip, result_code, http_status, method, url, host, mime, denied, bump_mode, err_code)
		VALUES (%d, 1, '10.0.0.5', '%s', 200, 'CONNECT', 'a.example:443', 'a.example', '-', 0, '%s', '-')`
	for _, statement := range []string{
		fmt.Sprintf(logInsert, 3600_500, "NONE_NONE", "splice"),
		fmt.Sprintf(logInsert, 3600_600, "TCP_TUNNEL", "splice"),
		fmt.Sprintf(logInsert, 3600_700, "NONE_NONE", "-"),
		"INSERT INTO stats_traffic (hour, client_ip, host, denied, requests) VALUES (3600, '10.0.0.5', 'a.example', 0, 3)",
		"INSERT INTO stats_results (hour, result_code, method, denied, tls, requests) VALUES (3600, 'NONE_NONE', 'CONNECT', 0, 'splice', 1)",
		"INSERT INTO stats_results (hour, result_code, method, denied, tls, requests) VALUES (3600, 'NONE_NONE', 'CONNECT', 0, '', 1)",
		"INSERT INTO stats_results (hour, result_code, method, denied, tls, requests) VALUES (3600, 'TCP_TUNNEL', 'CONNECT', 0, 'splice', 1)",
		"PRAGMA user_version = 3",
	} {
		if _, err := raw.ExecContext(ctx, statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}

	db, err := Open(ctx, path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	totals, err := db.Q().Totals(ctx, time.Unix(0, 0), time.Unix(7200, 0))
	if err != nil || totals.Requests != 2 {
		t.Fatalf("totals = %+v, %v", totals, err)
	}
	codes, err := db.Q().TopResultCodes(ctx, time.Unix(0, 0), time.Unix(7200, 0), 5)
	if err != nil || len(codes) != 2 {
		t.Fatalf("result codes = %+v, %v", codes, err)
	}
	bumped, spliced, err := db.Q().TLSCounts(ctx, time.Unix(0, 0), time.Unix(7200, 0))
	if err != nil || bumped != 0 || spliced != 1 {
		t.Fatalf("tls counts = %d/%d, %v", bumped, spliced, err)
	}
}

// TestMigrationToTLSMode checks that migration 5 turns the TLS switch of a
// client into a mode: switched on becomes "bump", off becomes "inherit".
func TestMigrationToTLSMode(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "v4.db")
	raw, err := sql.Open("sqlite", path+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"migrations/0001_init.sql", "migrations/0002_stats.sql",
		"migrations/0003_tls.sql", "migrations/0004_tls_step_stats.sql"} {
		script, err := migrationFiles.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := raw.ExecContext(ctx, string(script)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	for _, statement := range []string{
		"INSERT INTO clients (id, address, created_at, tls_bump) VALUES (1, '10.0.0.5', 1, 1)",
		"INSERT INTO clients (id, address, created_at, tls_bump) VALUES (2, '10.0.0.6', 1, 0)",
		"PRAGMA user_version = 4",
	} {
		if _, err := raw.ExecContext(ctx, statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := Open(ctx, path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for id, want := range map[int64]TLSMode{1: TLSBump, 2: TLSInherit} {
		client, err := db.Q().ClientByID(ctx, id)
		if err != nil || client.TLSMode != want {
			t.Errorf("client %d: mode %q, %v; want %q", id, client.TLSMode, err, want)
		}
	}
	if err := db.Q().SetClientTLSMode(ctx, 2, "sometimes"); err != ErrInvalidTLSMode {
		t.Errorf("invalid mode accepted: %v", err)
	}
	if _, err := db.Q().CreateClient(ctx, "10.0.0.7", "", time.Unix(1, 0)); err != nil {
		t.Fatal(err)
	}
	if client, err := db.Q().ClientByAddress(ctx, "10.0.0.7"); err != nil || client.TLSMode != TLSInherit {
		t.Errorf("new client mode %q, %v", client.TLSMode, err)
	}
}
