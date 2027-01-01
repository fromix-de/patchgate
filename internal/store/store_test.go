package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/fromix-de/patchgate/internal/rule"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	db, err := Open(context.Background(), filepath.Join(t.TempDir(), "test.db"), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	return db
}

func TestMigrationsAreIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	for range 2 {
		db, err := Open(context.Background(), path, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPolicyLifecycle(t *testing.T) {
	ctx := context.Background()
	db := openTestStore(t)
	q := db.Q()
	now := time.Unix(1_700_000_000, 0)

	clientID, err := q.CreateClient(ctx, "203.0.113.5", "host-a", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := q.CreateClient(ctx, "203.0.113.5", "", now); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate client: %v", err)
	}
	groupID, err := q.CreateGroup(ctx, "debian-servers", "", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.SetClientGroups(ctx, clientID, []int64{groupID}); err != nil {
		t.Fatal(err)
	}
	presetID, err := q.CreatePreset(ctx, "Debian", "", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.AddPresetRule(ctx, presetID, rule.Wildcard, ".debian.org", "", now); err != nil {
		t.Fatal(err)
	}
	if err := q.SetAssignments(ctx, GroupTarget(groupID), []int64{presetID}, "admin", now); err != nil {
		t.Fatal(err)
	}
	if _, err := q.PutRule(ctx, ClientTarget(clientID), rule.Domain, "example.com", rule.Override{}, false, time.Time{}, "admin", now); err != nil {
		t.Fatal(err)
	}
	if _, err := q.PutRule(ctx, ClientTarget(clientID), rule.Domain, "temp.example.com", rule.Override{}, false, now.Add(time.Hour), "admin", now); err != nil {
		t.Fatal(err)
	}
	if _, err := q.PutRule(ctx, Target{}, rule.Domain, "x.com", rule.Override{}, false, time.Time{}, "admin", now); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("invalid target: %v", err)
	}

	policy, err := q.LoadPolicy(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(policy.Clients) != 1 || len(policy.Clients[0].Entries) != 2 {
		t.Fatalf("client policy = %+v", policy.Clients)
	}
	if len(policy.Groups) != 1 || policy.Groups[0].Addresses[0] != "203.0.113.5" || policy.Groups[0].PresetIDs[0] != presetID {
		t.Fatalf("group policy = %+v", policy.Groups)
	}

	later := now.Add(2 * time.Hour)
	policy, err = q.LoadPolicy(ctx, later)
	if err != nil {
		t.Fatal(err)
	}
	if len(policy.Clients[0].Entries) != 1 {
		t.Fatalf("expired rule still effective: %+v", policy.Clients[0].Entries)
	}
	removed, err := q.DeleteExpiredRules(ctx, later)
	if err != nil || removed != 1 {
		t.Fatalf("DeleteExpiredRules = %d, %v", removed, err)
	}

	if err := q.DeleteClient(ctx, clientID); err != nil {
		t.Fatal(err)
	}
	rules, err := q.ListRules(ctx, RuleFilter{}, later)
	if err != nil || len(rules) != 0 {
		t.Fatalf("rules after client delete = %v, %v", rules, err)
	}
	members, err := q.GroupMembers(ctx, groupID)
	if err != nil || len(members) != 0 {
		t.Fatalf("members after client delete = %v, %v", members, err)
	}
}

func TestPutRuleReplacesLifetime(t *testing.T) {
	ctx := context.Background()
	q := openTestStore(t).Q()
	now := time.Unix(1_700_000_000, 0)
	clientID, err := q.CreateClient(ctx, "203.0.113.7", "", now)
	if err != nil {
		t.Fatal(err)
	}
	target := ClientTarget(clientID)
	if _, err := q.PutRule(ctx, target, rule.Domain, "a.com", rule.Override{}, false, now.Add(time.Hour), "admin", now); err != nil {
		t.Fatal(err)
	}
	if _, err := q.PutRule(ctx, target, rule.Domain, "a.com", rule.Override{}, false, time.Time{}, "admin", now); err != nil {
		t.Fatal(err)
	}
	rules, err := q.ListRules(ctx, RuleFilter{ClientID: clientID}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 1 || !rules[0].Permanent() {
		t.Fatalf("rules = %+v", rules)
	}
}

func TestTouchClient(t *testing.T) {
	ctx := context.Background()
	q := openTestStore(t).Q()
	seen := time.Unix(1_700_000_000, 0)
	if _, err := q.TouchClient(ctx, "203.0.113.9", seen, false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("touch without create: %v", err)
	}
	first, err := q.TouchClient(ctx, "203.0.113.9", seen, true)
	if err != nil {
		t.Fatal(err)
	}
	second, err := q.TouchClient(ctx, "203.0.113.9", seen.Add(-time.Hour), true)
	if err != nil || second.ID != first.ID {
		t.Fatalf("second touch = %+v, %v", second, err)
	}
	client, err := q.ClientByID(ctx, first.ID)
	if err != nil || !client.LastSeenAt.Equal(seen) {
		t.Fatalf("last seen = %v, %v", client.LastSeenAt, err)
	}
}

func TestLogEntries(t *testing.T) {
	ctx := context.Background()
	q := openTestStore(t).Q()
	base := time.Unix(1_700_000_000, 0)
	for index, denied := range []bool{true, false, true} {
		entry := LogEntry{Time: base.Add(time.Duration(index) * time.Minute), ClientIP: "203.0.113.1", ResultCode: "TCP_DENIED",
			HTTPStatus: 403, Method: "CONNECT", URL: "a.example.com:443", Host: "a.example.com", MIME: "-", Denied: denied}
		if _, err := q.InsertLogEntry(ctx, entry); err != nil {
			t.Fatal(err)
		}
	}
	denied, err := q.ListLogEntries(ctx, LogFilter{DeniedOnly: true, Limit: 10})
	if err != nil || len(denied) != 2 || denied[0].ID < denied[1].ID {
		t.Fatalf("denied = %+v, %v", denied, err)
	}
	removed, err := q.DeleteLogEntriesBefore(ctx, base.Add(90*time.Second))
	if err != nil || removed != 2 {
		t.Fatalf("removed = %d, %v", removed, err)
	}
}

func TestInTxRollsBack(t *testing.T) {
	ctx := context.Background()
	db := openTestStore(t)
	failure := errors.New("abort")
	err := db.InTx(ctx, func(q Queries) error {
		if _, err := q.CreateGroup(ctx, "temp", "", time.Now()); err != nil {
			return err
		}
		return failure
	})
	if !errors.Is(err, failure) {
		t.Fatalf("err = %v", err)
	}
	groups, err := db.Q().ListGroups(ctx)
	if err != nil || len(groups) != 0 {
		t.Fatalf("groups after rollback = %v, %v", groups, err)
	}
}
