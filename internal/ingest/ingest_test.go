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

	"github.com/fromix-de/patchgate/internal/dnsptr"
	"github.com/fromix-de/patchgate/internal/events"
	"github.com/fromix-de/patchgate/internal/logtail"
	"github.com/fromix-de/patchgate/internal/store"
)

func TestIngestStoresEntriesAndCreatesClients(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	dir := t.TempDir()
	logPath := filepath.Join(dir, "access.log")
	content := "1733312345.678 0 192.168.10.5 TCP_DENIED/403 CONNECT deb.debian.org:443 -\n" +
		"this line is malformed\n" +
		"1733312346.000 12 192.168.10.6 TCP_TUNNEL/200 CONNECT example.com:443 -\n"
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
	var observed int
	ptr := NewPTRWorker(func() dnsptr.Resolver { return dnsptr.Resolver{Server: "127.0.0.1:1", Timeout: time.Millisecond} }, db, PTRSettings{QueueSize: 4}, logger)
	tailer := &logtail.Tailer{Path: logPath, PollInterval: 10 * time.Millisecond, MaxLineBytes: 4096, Logger: logger}
	ingester := New(db, tailer, broker, ptr, func(_ context.Context, entries []store.LogEntry) { observed += len(entries) },
		Settings{AutoCreateClients: func() bool { return true }, BatchSize: 10, BatchInterval: 20 * time.Millisecond}, logger)
	done := make(chan error, 1)
	go func() { done <- ingester.Run(ctx) }()

	select {
	case views := <-updates:
		if len(views) != 2 || views[0].ClientID == 0 || views[0].Host != "deb.debian.org" {
			t.Fatalf("views = %+v", views)
		}
	case <-time.After(3 * time.Second):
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
	offset, err := db.Q().GetMeta(context.Background(), metaOffset)
	if err != nil || offset != strconv.Itoa(len(content)) {
		t.Fatalf("stored offset = %q, %v (file size %d)", offset, err, len(content))
	}
	if observed != 2 {
		t.Fatalf("observer saw %d entries", observed)
	}
}
