package report

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	core "github.com/fromix-de/libgate/store"

	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/store"
)

type fixture struct {
	t   *testing.T
	ctx context.Context
	q   store.Queries
	now time.Time
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	db, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "test.db"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return fixture{t: t, ctx: context.Background(), q: db.Q(), now: time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)}
}

func (f fixture) must(err error) {
	f.t.Helper()
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f fixture) client(address, alias string) int64 {
	f.t.Helper()
	id, err := f.q.CreateClient(f.ctx, address, alias, f.now)
	f.must(err)
	return id
}

func (f fixture) group(name string, members ...int64) int64 {
	f.t.Helper()
	id, err := f.q.CreateGroup(f.ctx, name, "", f.now)
	f.must(err)
	for _, member := range members {
		f.must(f.q.AddMember(f.ctx, id, member))
	}
	return id
}

func (f fixture) preset(name string, values ...string) int64 {
	f.t.Helper()
	id, err := f.q.CreatePreset(f.ctx, name, "", f.now)
	f.must(err)
	for _, value := range values {
		f.must(f.q.AddPresetRule(f.ctx, id, rule.Wildcard, value, "", f.now))
	}
	return id
}

func (f fixture) rule(target store.Target, value string, expires time.Time, tlsBump bool) {
	f.t.Helper()
	_, err := f.q.PutRule(f.ctx, target, rule.Domain, value, rule.Override{}, tlsBump, expires, "admin", f.now)
	f.must(err)
}

func (f fixture) build() Report {
	f.t.Helper()
	report, err := Build(f.ctx, f.q, f.now)
	f.must(err)
	return report
}

func findHost(t *testing.T, report Report, name string) Host {
	t.Helper()
	for _, host := range report.Hosts {
		if host.Name == name {
			return host
		}
	}
	t.Fatalf("host %q missing", name)
	return Host{}
}

func findDestination(t *testing.T, host Host, value string) Destination {
	t.Helper()
	for _, destination := range host.Destinations {
		if destination.Value == value {
			return destination
		}
	}
	t.Fatalf("destination %q missing for %s", value, host.Name)
	return Destination{}
}

// TestBuildMergesSourcesOfHost checks that rules of the host, rules of its
// groups and allow lists of both end up in one list per host, with every
// source named once per approval.
func TestBuildMergesSourcesOfHost(t *testing.T) {
	f := newFixture(t)
	web := f.client("203.0.113.10", "web01")
	other := f.client("203.0.113.11", "db01")
	servers := f.group("Servers", web)
	debian := f.preset("Debian", ".debian.org")
	f.must(f.q.SetAssignments(f.ctx, store.GroupTarget(servers), []int64{debian}, "admin", f.now))
	f.must(f.q.SetAssignments(f.ctx, store.ClientTarget(web), []int64{debian}, "admin", f.now))
	f.rule(store.ClientTarget(web), "pypi.org", time.Time{}, true)
	f.rule(store.GroupTarget(servers), "pypi.org", f.now.Add(48*time.Hour), false)
	f.rule(store.ClientTarget(other), "example.org", time.Time{}, false)

	report := f.build()
	host := findHost(t, report, "web01")
	if len(host.Destinations) != 2 {
		t.Fatalf("destinations = %+v, want 2", host.Destinations)
	}
	debianEntry := findDestination(t, host, ".debian.org")
	if len(debianEntry.Sources) != 2 || debianEntry.Sources[0].Kind != SourcePreset {
		t.Errorf("sources of .debian.org = %+v", debianEntry.Sources)
	}
	pypi := findDestination(t, host, "pypi.org")
	if len(pypi.Sources) != 2 || !pypi.ExpiresAt.IsZero() || pypi.TLS != TLSAlways {
		t.Errorf("pypi.org = %+v, want two sources, permanent, TLS always", pypi)
	}
	if got := findHost(t, report, "db01"); len(got.Destinations) != 1 || got.Destinations[0].Value != "example.org" {
		t.Errorf("db01 destinations = %+v", got.Destinations)
	}
	if len(report.Presets) != 1 || len(report.Presets[0].UsedBy) != 2 || !report.Presets[0].UsedBy[0].IsGroup ||
		report.Presets[0].UsedBy[0].Members != 1 {
		t.Errorf("presets = %+v", report.Presets)
	}
}

// TestBuildLeavesOutExpiredAndUnassigned checks that expired rules and
// allow lists without an assignment are not part of the report, and that a
// host without approvals is listed with an empty destination list.
func TestBuildLeavesOutExpiredAndUnassigned(t *testing.T) {
	f := newFixture(t)
	host := f.client("203.0.113.20", "")
	f.preset("Unused", ".example.com")
	f.rule(store.ClientTarget(host), "old.example.org", f.now.Add(time.Hour), false)
	f.now = f.now.Add(2 * time.Hour)

	report := f.build()
	if len(report.Presets) != 0 {
		t.Errorf("presets = %+v, want none", report.Presets)
	}
	if got := findHost(t, report, "203.0.113.20"); len(got.Destinations) != 0 {
		t.Errorf("destinations = %+v, want none", got.Destinations)
	}
	if report.RuleCount != 0 {
		t.Errorf("rule count = %d, want 0", report.RuleCount)
	}
}

// TestBuildNeverInspectWins checks that an allow list with "never inspect"
// overrides an "always inspect" rule for the same destination, as Squid's
// decision order does.
func TestBuildNeverInspectWins(t *testing.T) {
	f := newFixture(t)
	host := f.client("203.0.113.30", "fw01")
	vendor := f.preset("Vendor", "updates.example.net")
	f.must(f.q.SetPresetTLSMode(f.ctx, vendor, store.TLSSplice))
	f.must(f.q.SetAssignments(f.ctx, store.ClientTarget(host), []int64{vendor}, "admin", f.now))
	_, err := f.q.PutRule(f.ctx, store.ClientTarget(host), rule.Wildcard, "updates.example.net", rule.Override{}, true,
		time.Time{}, "admin", f.now)
	f.must(err)

	destination := findDestination(t, findHost(t, f.build(), "fw01"), "updates.example.net")
	if destination.TLS != TLSNever {
		t.Errorf("TLS = %q, want %q", destination.TLS, TLSNever)
	}
}

// TestBuildLastChangeIgnoresDownloads checks that the as-of time comes from
// changes of the approvals, not from downloads such as an earlier report.
func TestBuildLastChangeIgnoresDownloads(t *testing.T) {
	f := newFixture(t)
	change := f.now.Add(-time.Hour)
	f.must(f.q.AddAudit(f.ctx, core.AuditEntry{Time: change, Username: "admin", Action: "rule.create"}))
	f.must(f.q.AddAudit(f.ctx, core.AuditEntry{Time: f.now, Username: "admin", Action: "report.export"}))

	if got := f.build().LastChange; !got.Equal(change) {
		t.Errorf("last change = %v, want %v", got, change)
	}
}
