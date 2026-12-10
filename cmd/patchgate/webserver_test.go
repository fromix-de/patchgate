package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestWebServerRebind(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") })
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	web := newWebServer(&http.Server{Handler: handler}, false, time.Second, logger)
	if err := web.Listen("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	first := web.current.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- web.Run(ctx) }()
	expectServed(t, first, true)

	if err := web.Rebind("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	second := web.current.Addr().String()
	expectServed(t, second, true)
	expectServed(t, first, false)

	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	if err := web.Rebind(busy.Addr().String()); err == nil {
		t.Fatal("rebind to a busy port succeeded")
	}
	expectServed(t, second, true)

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run did not stop")
	}
}

func expectServed(t *testing.T, address string, served bool) {
	t.Helper()
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	response, err := client.Get("http://" + address + "/")
	if !served {
		if err == nil {
			response.Body.Close()
			t.Fatalf("%s still served", address)
		}
		return
	}
	if err != nil {
		t.Fatalf("%s: %v", address, err)
	}
	defer response.Body.Close()
	if body, _ := io.ReadAll(response.Body); string(body) != "ok" {
		t.Fatalf("%s: %q", address, body)
	}
}
