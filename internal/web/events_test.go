package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// An open live-log stream must not hold the shutdown of the HTTP server
// until its timeout.
func TestShutdownEndsEventStreams(t *testing.T) {
	env := newTestEnv(t)
	server := httptest.NewUnstartedServer(env.handler)
	server.Config.RegisterOnShutdown(env.server.CloseStreams)
	server.Start()
	defer server.Close()

	request, err := http.NewRequest(http.MethodGet, server.URL+"/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.SetBasicAuth(env.viewer.Username, testPassword)
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("events: %d", response.StatusCode)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	started := time.Now()
	if err := server.Config.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown with open stream: %v", err)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Errorf("shutdown took %v", elapsed)
	}
}
