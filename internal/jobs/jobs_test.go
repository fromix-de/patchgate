package jobs

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fromix-de/libgate/cert"
	"github.com/fromix-de/libgate/notify"
	"github.com/fromix-de/patchgate/internal/policy"
	"github.com/fromix-de/patchgate/internal/squidconf"
	"github.com/fromix-de/patchgate/internal/store"
	"github.com/fromix-de/patchgate/internal/tlscert"
)

func TestRecordTLSEvents(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	now := time.Date(2026, 12, 8, 7, 0, 0, 0, time.UTC)
	expiring := tlscert.ModeStatus{Found: true, Cert: &cert.Certificate{NotAfter: now.Add(48 * time.Hour)}}
	states := []tlscert.State{
		{Enabled: false},                             // off: nothing
		{Enabled: true, ListenOK: false},             // no IP address
		{Enabled: true, ListenOK: true, Known: true}, // no usable certificate
		{Enabled: true, ListenOK: true, Known: true, Active: true, Cert: expiring}, // expires
	}
	var board notify.Board
	for _, state := range states {
		if err := board.Report(ctx, db.Q().Queries, now, tlsAlarms(state, nil, now, 30*24*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	if err := board.Report(ctx, db.Q().Queries, now, tlsAlarms(states[0], errors.New("timeout"), now, time.Hour)); err != nil {
		t.Fatal(err)
	}
	events, err := db.Q().SystemEvents(ctx, now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, event := range events {
		got = append(got, event.Kind+"="+event.Detail)
	}
	want := "cert_helper=timeout,certificate=2026-12-10T07:00:00Z,tls_inactive=address,tls_inactive=certificate"
	if strings.Join(got, ",") != want {
		t.Errorf("events = %s", strings.Join(got, ","))
	}
}

type quietSquid struct{}

func (quietSquid) Parse(context.Context) error       { return nil }
func (quietSquid) Reconfigure(context.Context) error { return nil }

// After a restore the files of Squid are complete, only its certificate
// cache is missing. The configuration does not change, so nothing else
// would restart Squid.
func TestRefreshTLSStatusCreatesMissingCertDB(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	root := filepath.ToSlash(t.TempDir())
	layout := squidconf.Layout{ConfFile: root + "/conf.d/sg.conf", WhitelistDir: root + "/whitelists"}
	for _, dir := range []string{"/conf.d", "/whitelists"} {
		if err := os.Mkdir(filepath.FromSlash(root+dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	missing, enabled := `,"cert_db_missing":true`, true
	client := tlscert.NewClient(func(context.Context, []string, []byte) ([]byte, error) {
		return []byte(`{"status":{"modes":{"local_ca":{"found":true,"cert":{"subject":"CN=x"},"checks":[]}}` + missing + `}}`), nil
	}, "config.yaml")
	gate := tlscert.NewGate(client, func() tlscert.Switch {
		return tlscert.Switch{Enabled: enabled, Mode: "local_ca", Listen: "192.0.2.10:3128"}
	})
	var restarts []bool
	restart := func(_ context.Context, listener squidconf.Listener) error {
		restarts = append(restarts, listener.TLSInspection)
		return nil
	}
	options := func() squidconf.Options {
		return squidconf.Options{Listen: "192.0.2.10:3128", TLSInspection: gate.Active(), TLSPortName: "sg_bump",
			Bump: squidconf.BumpSettings{CertFile: "/etc/squid/ca.pem", KeyFile: "/etc/squid/ca.key", Certgen: "/usr/local/certgen",
				CertDB: "/var/squid/ssl_db", CertDBSize: "4MB", CertMemCacheSize: "4MB", CertgenChildren: 1, CABundle: "/etc/ssl/cert.pem"}}
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	applier := policy.NewApplier(db, squidconf.NewWriter(layout, quietSquid{}), layout, options, restart, logger)
	refresh := RefreshTLSStatus(client, gate, applier, db, func() int { return 30 }, new(notify.Board))
	run := func() {
		t.Helper()
		if err := refresh(ctx); err != nil {
			t.Fatal(err)
		}
	}
	missing = ""
	run() // installs the files, with a restart of its own
	restarts, missing = nil, `,"cert_db_missing":true`
	run()
	if len(restarts) != 1 || !restarts[0] {
		t.Fatalf("restarts = %v, want one with a new certificate cache", restarts)
	}
	missing = ""
	run()
	enabled, missing = false, `,"cert_db_missing":true`
	run()
	if len(restarts) != 2 || restarts[1] {
		t.Errorf("restarts = %v, want only the one that switches TLS inspection off", restarts)
	}
	run()
	if len(restarts) != 2 {
		t.Errorf("restarted without TLS inspection: %v", restarts)
	}
}
