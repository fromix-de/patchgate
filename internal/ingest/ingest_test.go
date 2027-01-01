package ingest

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/fromix-de/libgate/dnsptr"
	"github.com/fromix-de/libgate/events"
	"github.com/fromix-de/patchgate/internal/config"
	"github.com/fromix-de/patchgate/internal/store"
)

func TestIngestStoresEntriesAndCreatesClients(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	dir := t.TempDir()
	logPath := filepath.Join(dir, "access.log")
	content := "1733312345.678 0 198.51.100.5 TCP_DENIED/403 CONNECT deb.debian.org:443 -\n" +
		"this line is malformed\n" +
		"1733312346.000 12 198.51.100.6 TCP_TUNNEL/200 CONNECT example.com:443 -\n" +
		"1733312347.000 0 198.51.100.7 NONE_NONE/000 NONE error:transaction-end-before-headers -\n"
	if err := os.WriteFile(logPath, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(ctx, filepath.Join(dir, "test.db"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	broker := events.NewBroker[[]View](1)
	updates, unsubscribe, err := broker.Subscribe()
	if err != nil {
		t.Fatal(err)
	}
	defer unsubscribe()
	ptr := dnsptr.NewWorker(func() dnsptr.Resolver { return dnsptr.Resolver{Server: "127.0.0.1:1", Timeout: time.Millisecond} }, db.Store, dnsptr.WorkerSettings{QueueSize: 4}, logger)
	cfg := config.Defaults()
	cfg.Squid.AccessLog = logPath
	cfg.Logs.PollInterval, cfg.Logs.BatchSize, cfg.Logs.BatchInterval = 10*time.Millisecond, 10, 20*time.Millisecond
	cfg.Logs.ReadExistingOnFirstRun = true
	log := New(cfg, db, broker, ptr, func() bool { return true }, logger)
	done := make(chan error, 1)
	go func() { done <- log.Run(ctx) }()

	select {
	case views := <-updates:
		if len(views) != 3 || views[2].ClientID != 0 || views[0].ClientID == 0 || views[0].Host != "deb.debian.org" {
			t.Fatalf("views = %+v", views)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("no update published")
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("ingester stopped with %v", err)
	}

	clients, err := db.Q().ListClients(context.Background())
	if err != nil || len(clients) != 2 {
		t.Fatalf("clients = %+v, %v", clients, err)
	}
	offset, err := db.Q().GetMeta(context.Background(), "access_log.offset")
	if err != nil || offset != strconv.Itoa(len(content)) {
		t.Fatalf("stored offset = %q, %v (file size %d)", offset, err, len(content))
	}
}
