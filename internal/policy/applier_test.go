package policy

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"testing"
	"time"

	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/squidconf"
	"github.com/fromix-de/patchgate/internal/store"
)

type switchController struct {
	failParse  bool
	failReload bool
}

func (c *switchController) Parse(context.Context) error {
	if c.failParse {
		return errors.New("FATAL: rejected")
	}
	return nil
}

func (c *switchController) Reconfigure(context.Context) error {
	if c.failReload {
		return errors.New("squid not running")
	}
	return nil
}

func newTestApplier(t *testing.T) (*Applier, *store.Store, *switchController, squidconf.Layout) {
	t.Helper()
	root := filepath.ToSlash(t.TempDir())
	for _, dir := range []string{"conf.d", "whitelists"} {
		if err := os.Mkdir(filepath.FromSlash(path.Join(root, dir)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	layout := squidconf.Layout{ConfFile: path.Join(root, "conf.d", "sg.conf"), WhitelistDir: path.Join(root, "whitelists")}
	db, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "test.db"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	controller := &switchController{}
	noDirectives := func(context.Context) ([]string, error) { return nil, nil }
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	noOptions := func() squidconf.Options { return squidconf.Options{} }
	return NewApplier(db, squidconf.NewWriter(layout, controller), layout, noOptions, noDirectives, nil, logger), db, controller, layout
}

func addRule(ctx context.Context, value string) func(store.Queries) error {
	return func(q store.Queries) error {
		id, err := q.CreateClient(ctx, "10.0.0."+value[:1], "", time.Now())
		if err != nil {
			return err
		}
		_, err = q.PutRule(ctx, store.ClientTarget(id), rule.Domain, value, rule.Override{}, false, time.Time{}, "test", time.Now())
		return err
	}
}

func TestChangeRollsBackDatabaseWhenSquidRejects(t *testing.T) {
	ctx := context.Background()
	applier, db, controller, _ := newTestApplier(t)
	controller.failParse = true
	if err := applier.Change(ctx, addRule(ctx, "1.example.com")); !errors.Is(err, squidconf.ErrParse) {
		t.Fatalf("err = %v, want ErrParse", err)
	}
	clients, err := db.Q().ListClients(ctx)
	if err != nil || len(clients) != 0 {
		t.Fatalf("database change was committed: %v, %v", clients, err)
	}
	if applier.Status().LastError == "" {
		t.Fatal("status does not report the failure")
	}
	controller.failParse = false
	if err := applier.Change(ctx, addRule(ctx, "2.example.com")); err != nil {
		t.Fatal(err)
	}
	if applier.Status().LastError != "" {
		t.Fatal("status not cleared after success")
	}
}

func TestChangeCommitsWhenOnlyReloadFails(t *testing.T) {
	ctx := context.Background()
	applier, db, controller, layout := newTestApplier(t)
	controller.failReload = true
	if err := applier.Change(ctx, addRule(ctx, "3.example.com")); !errors.Is(err, squidconf.ErrReconfigure) {
		t.Fatalf("err = %v, want ErrReconfigure", err)
	}
	clients, err := db.Q().ListClients(ctx)
	if err != nil || len(clients) != 1 {
		t.Fatalf("clients = %v, %v", clients, err)
	}
	if _, err := os.Stat(filepath.FromSlash(layout.ConfFile)); err != nil {
		t.Fatalf("configuration not written: %v", err)
	}
}

func TestMutationErrorWritesNothing(t *testing.T) {
	ctx := context.Background()
	applier, _, _, layout := newTestApplier(t)
	failure := errors.New("validation failed")
	if err := applier.Change(ctx, func(store.Queries) error { return failure }); !errors.Is(err, failure) {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(filepath.FromSlash(layout.ConfFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("configuration written after failed mutation: %v", err)
	}
}

func TestPortChangeRestartsSquid(t *testing.T) {
	ctx := context.Background()
	applier, _, _, _ := newTestApplier(t)
	options := squidconf.Options{Listen: "3128"}
	applier.options = func() squidconf.Options { return options }
	var restarts []bool
	applier.restart = func(_ context.Context, resetCertDB bool) error {
		restarts = append(restarts, resetCertDB)
		return nil
	}
	if err := applier.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if len(restarts) != 1 {
		t.Fatalf("first apply with an unknown port: restarts = %v", restarts)
	}
	if err := applier.Change(ctx, addRule(ctx, "1.example.com")); err != nil {
		t.Fatal(err)
	}
	if len(restarts) != 1 {
		t.Errorf("a rule change restarted Squid: %v", restarts)
	}
	options = squidconf.Options{Listen: "192.0.2.10:3128", TLSInspection: true, TLSPortName: "sg_bump", Bump: squidconf.BumpSettings{
		CertFile: "/etc/squid/ssl/local_ca/ca.pem", KeyFile: "/etc/squid/ssl/local_ca/ca.key", CertMemCacheSize: "16MB",
		Certgen: "/usr/local/libexec/squid/security_file_certgen", CertDB: "/var/squid/ssl_db", CertDBSize: "16MB",
		CertgenChildren: 5, CABundle: "/etc/ssl/cert.pem",
	}}
	if err := applier.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if len(restarts) != 2 || !restarts[1] {
		t.Errorf("switching TLS inspection on: restarts = %v, want a restart with a new certificate cache", restarts)
	}
	if err := applier.Restart(ctx); err != nil || len(restarts) != 3 || !restarts[2] {
		t.Errorf("explicit restart: %v %v", err, restarts)
	}
}
