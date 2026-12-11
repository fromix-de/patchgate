package backup

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"testing"
	"time"

	"github.com/fromix-de/patchgate/internal/config"
	"github.com/fromix-de/patchgate/internal/settings"
	"github.com/fromix-de/patchgate/internal/store"
)

func newTestService(t *testing.T, now *time.Time) *Service {
	t.Helper()
	ctx := context.Background()
	root := filepath.ToSlash(t.TempDir())
	cfg := config.Defaults()
	cfg.Path = path.Join(root, "config.yaml")
	cfg.SettingsFile = path.Join(root, "settings.yaml")
	cfg.UI.Timezone = "UTC"
	if err := os.WriteFile(cfg.Path, []byte("# test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	live, _, err := settings.Load(cfg)
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(ctx, filepath.Join(root, "patchgate.db"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return &Service{Store: db, Live: live, Dir: t.TempDir(), Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now: func() time.Time { return *now }}
}

func TestRunOncePerNightAndRotate(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 1, 0, 0, 0, time.UTC)
	service := newTestService(t, &now)
	values := service.Live.Values()
	values.Backup = settings.BackupValues{Enabled: true, Time: "02:00", Keep: 3}
	if err := service.Live.Save(values, nil); err != nil {
		t.Fatal(err)
	}
	for day := 0; day < 5; day++ {
		for _, hour := range []int{3, 4} { // the second run of a night creates nothing
			now = time.Date(2026, 12, 1+day, hour, 0, 0, 0, time.UTC)
			if err := service.Run(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	files, err := service.List()
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, file := range files {
		names = append(names, file.Name)
	}
	want := []string{"patchgate-backup-20261205-030000.tar.gz", "patchgate-backup-20261204-030000.tar.gz", "patchgate-backup-20261203-030000.tar.gz"}
	if len(names) != len(want) {
		t.Fatalf("files = %v", names)
	}
	for i := range want {
		if names[i] != want[i] {
			t.Fatalf("files = %v, want %v", names, want)
		}
	}
	if message, err := service.LastError(ctx); err != nil || message != "" {
		t.Fatalf("last error = %q, %v", message, err)
	}
}

func TestRunRecordsFailure(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	service := newTestService(t, &now)
	service.Dir = filepath.Join(service.Dir, "missing")
	if err := service.Run(ctx); err == nil {
		t.Fatal("no error for a missing directory")
	}
	message, err := service.LastError(ctx)
	if err != nil || message == "" {
		t.Fatalf("last error = %q, %v", message, err)
	}
	events, err := service.Store.Q().SystemEvents(ctx, now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil || len(events) != 1 || events[0].Kind != store.EventBackup {
		t.Fatalf("events = %v, %v", events, err)
	}
	leftovers, err := filepath.Glob(filepath.Join(filepath.Dir(service.Store.Path()), ".backup-*"))
	if err != nil || len(leftovers) != 0 {
		t.Fatalf("snapshot not removed: %v %v", leftovers, err)
	}
	// The failed slot is not retried in the same night.
	now = now.Add(time.Hour)
	if err := service.Run(ctx); err != nil {
		t.Fatalf("second run: %v", err)
	}
}

func TestRunDisabled(t *testing.T) {
	now := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	service := newTestService(t, &now)
	values := service.Live.Values()
	values.Backup.Enabled = false
	if err := service.Live.Save(values, nil); err != nil {
		t.Fatal(err)
	}
	if err := service.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if files, err := service.List(); err != nil || len(files) != 0 {
		t.Fatalf("files = %v, %v", files, err)
	}
}
