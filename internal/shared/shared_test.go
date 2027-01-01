package shared

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fromix-de/libgate/pairstate"
	core "github.com/fromix-de/libgate/store"
	"github.com/fromix-de/patchgate/internal/config"
	"github.com/fromix-de/patchgate/internal/policy"
	"github.com/fromix-de/patchgate/internal/presets"
	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/settings"
	"github.com/fromix-de/patchgate/internal/squidconf"
	"github.com/fromix-de/patchgate/internal/store"
)

// testHash is a bcrypt hash of a random value nobody knows.
const testHash = "$2a$04$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234"

var ctx = context.Background()

type squid struct{ parse, reload error }

func (s *squid) Parse(context.Context) error       { return s.parse }
func (s *squid) Reconfigure(context.Context) error { return s.reload }

type node struct {
	Product
	db *store.Store
	*pairstate.Exchange
	t     *testing.T
	squid *squid
	conf  string
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func newNode(t *testing.T, listen string) node {
	t.Helper()
	root := filepath.ToSlash(t.TempDir())
	for _, dir := range []string{"conf.d", "whitelists", "pair"} {
		check(t, os.Mkdir(path.Join(root, dir), 0o700))
	}
	db, err := store.Open(ctx, path.Join(root, "test.db"), time.Second)
	check(t, err)
	t.Cleanup(func() { check(t, db.Close()) })
	cfg := config.Defaults()
	cfg.SettingsFile = path.Join(root, "settings.yaml")
	cfg.Squid.Listen = listen
	live, _, err := settings.Format.Load(cfg)
	check(t, err)
	layout := squidconf.Layout{ConfFile: path.Join(root, "conf.d", "sg.conf"), WhitelistDir: path.Join(root, "whitelists")}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	n := node{t: t, squid: &squid{}, conf: layout.ConfFile}
	applier := policy.NewApplier(db, squidconf.NewWriter(layout, n.squid), layout,
		func() squidconf.Options { return squidconf.NewOptions(live.Config(), false, noTexts) }, nil, logger)
	n.Product = New(db, live, applier, nil)
	n.db = db
	n.Exchange = &pairstate.Exchange{Dir: path.Join(root, "pair"), Name: "patchgate", Version: "1", Store: db.Store,
		Product: n.Product, Logger: logger, Now: time.Now}
	_, err = db.Q().CreateUser(ctx, "admin", testHash, core.RolesOf(core.RoleAdmin), time.Now())
	check(t, err)
	check(t, applier.Sync(ctx))
	return n
}

// fill creates entries of every kind.
func (n node) fill() {
	n.t.Helper()
	now := time.Now().Add(-time.Hour)
	check(n.t, n.Applier.Change(ctx, func(q store.Queries) error {
		_, userErr := q.CreateUser(ctx, "viewer", testHash, core.RolesOf(core.RoleViewer), now)
		group, groupErr := q.CreateGroup(ctx, "Server", "Test", now)
		client, clientErr := q.CreateClient(ctx, "203.0.113.10", "web", now)
		_, seenErr := q.TouchClient(ctx, "203.0.113.99", now, true)
		check(n.t, errors.Join(userErr, groupErr, clientErr, seenErr))
		check(n.t, presets.Import(ctx, q, presets.Document{Presets: []presets.Preset{
			{Name: "Updates", Rules: []presets.Rule{{Kind: "wildcard", Value: ".example.org", Note: "x"}, {Kind: "domain", Value: "example.net"}}},
		}}, now))
		preset, err := q.PresetByName(ctx, "Updates")
		check(n.t, err)
		_, ruleErr := q.PutRule(ctx, store.ClientTarget(client), rule.Domain, "example.com", rule.Override{Port: 8443, Protocol: "tunnel"}, false,
			time.Time{}, "admin", now)
		_, tempErr := q.PutRule(ctx, store.GroupTarget(group), rule.Domain, "temporary.example", rule.Override{}, true,
			time.Now().Add(time.Hour), "admin", now)
		_, exceptionErr := q.AddTLSException(ctx, rule.Domain, "bank.example", "note", "admin", now)
		_, networkErr := q.CreateNetwork(ctx, core.Network{Prefix: netip.MustParsePrefix("198.51.100.0/24"), Name: "Lab", Active: true, CreatedBy: "admin",
			CreatedAt: now, ExpiresAt: time.Now().Add(time.Hour), GroupIDs: []int64{group}, Excluded: []netip.Addr{netip.MustParseAddr("198.51.100.9")}})
		_, ignoredErr := q.AddIgnored(ctx, store.Target{}, rule.Domain, "ads.example", "", "admin", now)
		return errors.Join(ruleErr, tempErr, exceptionErr, networkErr, ignoredErr,
			q.AddMember(ctx, group, client), q.SetGroupTLSBump(ctx, group, true),
			q.SetAssignment(ctx, store.GroupTarget(group), preset.ID, true, "admin", now),
			q.PutPort(ctx, store.Port{Port: 8443, Protocol: "tunnel", Note: "test"}),
			q.PutAnomalyReaction(ctx, core.AnomalyReaction{Indicator: "fan_out", Address: "203.0.113.10", Kind: core.ReactionExclude,
				CreatedBy: "admin", CreatedAt: now}),
			q.PutAnomalyReaction(ctx, core.AnomalyReaction{Indicator: "fan_out", Address: "203.0.113.11", Kind: core.ReactionAck,
				CreatedBy: "admin", CreatedAt: now}))
	}))
	values := n.Settings.Values()
	values.UI.PageSize = 77
	check(n.t, n.Settings.Save(values, nil))
}

func (n node) state() pairstate.Document {
	n.t.Helper()
	check(n.t, n.Run(ctx))
	data, err := os.ReadFile(filepath.Join(n.Dir, pairstate.StateFile))
	check(n.t, err)
	d, err := pairstate.Decode(data)
	check(n.t, err)
	return d
}

func (n node) adopt(d pairstate.Document) pairstate.Result {
	n.t.Helper()
	data, err := json.Marshal(pairstate.Request{Replaces: n.state().Checksum, State: d})
	check(n.t, err)
	check(n.t, os.WriteFile(filepath.Join(n.Dir, pairstate.RequestFile), data, 0o600))
	check(n.t, n.Run(ctx))
	data, err = os.ReadFile(filepath.Join(n.Dir, pairstate.ResultFile))
	check(n.t, err)
	var result pairstate.Result
	check(n.t, json.Unmarshal(data, &result))
	return result
}

func (n node) config() string {
	n.t.Helper()
	data, err := os.ReadFile(n.conf)
	check(n.t, err)
	return string(data)
}

func TestAdoptCompleteState(t *testing.T) {
	a, b := newNode(t, "192.0.2.1:3128"), newNode(t, "192.0.2.2:3128")
	a.fill()
	// b has other ids, a host of its own log, entries a does not know and
	// an administrator whose rights have been withdrawn.
	_, err := b.db.Q().CreateGroup(ctx, "Old", "", time.Now())
	check(t, err)
	_, err = b.db.Q().TouchClient(ctx, "203.0.113.50", time.Now(), true)
	check(t, err)
	_, err = b.db.Q().CreateUser(ctx, "former", testHash, core.RolesOf(core.RoleAdmin), time.Now())
	check(t, err)

	want := a.state()
	if result := b.adopt(want); !result.Adopted || result.Error != "" {
		t.Fatalf("adoption: %+v", result)
	}
	if got := b.state(); pairstate.Compare(got.Head(), want.Head()) != pairstate.Same || string(got.Content) != string(want.Content) {
		t.Errorf("state after the adoption:\n%s\nwant\n%s", got.Content, want.Content)
	}
	q := b.db.Q()
	if _, err := q.UserByName(ctx, "former"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("withdrawn administrator: %v", err)
	}
	if _, err := q.ClientByAddress(ctx, "203.0.113.50"); err != nil {
		t.Errorf("host of the own log: %v", err)
	}
	if _, err := q.ClientByAddress(ctx, "203.0.113.99"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("host seen by the partner only: %v", err)
	}
	values := b.Settings.Values()
	if values.UI.PageSize != 77 || values.Proxy.Listen != "192.0.2.2:3128" {
		t.Errorf("settings: page size %d, listen %s", values.UI.PageSize, values.Proxy.Listen)
	}
	if text := b.config(); !strings.Contains(text, "192.0.2.2:3128") || strings.Contains(text, "192.0.2.1") {
		t.Errorf("Squid configuration:\n%s", text)
	}

	// A withdrawn approval disappears on the partner.
	check(t, a.Applier.Change(ctx, func(q store.Queries) error {
		client, err := q.ClientByAddress(ctx, "203.0.113.10")
		check(t, err)
		return q.DeleteClient(ctx, client.ID)
	}))
	if result := b.adopt(a.state()); !result.Adopted || result.Error != "" {
		t.Fatalf("second adoption: %+v", result)
	}
	if _, err := q.ClientByAddress(ctx, "203.0.113.10"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("deleted host: %v", err)
	}
}

func TestNoNewStateWithoutChange(t *testing.T) {
	a := newNode(t, "192.0.2.1:3128")
	a.fill()
	first := a.state()
	_, err := a.db.Q().TouchClient(ctx, "203.0.113.77", time.Now(), true)
	check(t, err)
	if got := a.state(); got.Checksum != first.Checksum {
		t.Error("a host seen in the log became a new state")
	}
	// Two hours later the temporary rule has expired, whether or not it was
	// removed already.
	a.Now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if got := a.state(); got.Checksum != first.Checksum {
		t.Error("an expired rule became a new state")
	}
	_, err = a.db.Q().DeleteExpiredRules(ctx, a.Now())
	check(t, err)
	if got := a.state(); got.Checksum != first.Checksum {
		t.Error("a removed expired rule became a new state")
	}
	// The partner takes over the rest.
	b := newNode(t, "192.0.2.2:3128")
	b.Now = a.Now
	if result := b.adopt(first); !result.Adopted || result.Error != "" {
		t.Errorf("adoption with an expired rule: %+v", result)
	}
}

func TestRejectedStateChangesNothing(t *testing.T) {
	a, b := newNode(t, "192.0.2.1:3128"), newNode(t, "192.0.2.2:3128")
	a.fill()
	before, config := b.state(), b.config()
	unchanged := func(step string) {
		t.Helper()
		if got := b.state(); got.Checksum != before.Checksum {
			t.Errorf("%s: state changed", step)
		}
		if b.config() != config || b.Settings.Values().UI.PageSize == 77 {
			t.Errorf("%s: configuration or settings changed", step)
		}
		if _, err := b.db.Q().GetMeta(ctx, "pair.settings_undo"); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("%s: saved settings left behind: %v", step, err)
		}
	}
	b.squid.parse = errors.New("FATAL: rejected")
	if result := b.adopt(a.state()); result.Adopted || result.Error == "" {
		t.Errorf("rejected by Squid: %+v", result)
	}
	b.squid.parse = nil
	unchanged("rejected by Squid")

	good := a.state().Content
	for name, damage := range map[string]func(*Content){
		"no administrator":   func(c *Content) { c.Users[0].Role = "viewer" },
		"no password hash":   func(c *Content) { c.Users[0].PasswordHash = "secret" },
		"injected directive": func(c *Content) { c.Rules[0].Value = "example.com\nhttp_access allow all" },
		"unknown target":     func(c *Content) { c.Rules[0].Target = Target{Group: "missing"} },
		"rule for everybody": func(c *Content) { c.Rules[0].Target = Target{} },
		"unknown preset":     func(c *Content) { c.Assignments[0].Preset = "missing" },
		"invalid settings":   func(c *Content) { c.Settings = "unknown: 1\n" },
		"doubled entry":      func(c *Content) { c.Rules = append(c.Rules, c.Rules[0]) },
	} {
		damaged := new(Content)
		check(t, json.Unmarshal(good, damaged))
		damage(damaged)
		data, err := json.Marshal(damaged)
		check(t, err)
		adopted, err := b.Adopt(ctx, data, time.Now(), func(core.Queries) error { return nil })
		if adopted || err == nil {
			t.Errorf("%s: adopted", name)
		}
		unchanged(name)
	}

	b.squid.reload = errors.New("not running")
	if result := b.adopt(a.state()); !result.Adopted || result.Error == "" {
		t.Errorf("not loaded by Squid: %+v", result)
	}
}

// The service stops after the settings were written, before the database
// has stored the state.
func TestRecover(t *testing.T) {
	n := newNode(t, "192.0.2.1:3128")
	before := n.Settings.Values()
	text, err := settings.Format.Encode(before)
	check(t, err)
	check(t, n.db.Q().SetMeta(ctx, "pair.settings_undo", string(text)))
	changed := before
	changed.UI.PageSize = 77
	check(t, n.Settings.Save(changed, nil))
	check(t, n.Recover(ctx))
	if got := n.Settings.Values().UI.PageSize; got != before.UI.PageSize {
		t.Errorf("page size %d", got)
	}
	check(t, n.Recover(ctx))
}

// noTexts leaves out the error pages.
func noTexts(string) func(string, ...any) string { return nil }
