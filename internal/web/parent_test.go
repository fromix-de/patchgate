package web

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/fromix-de/patchgate/internal/store"
)

func TestParentProxySettings(t *testing.T) {
	env := newTestEnv(t)
	form := url.Values{"parent_address": {"Proxy.Example.org"}, "parent_port": {"8080"}, "parent_username": {"svc"},
		"parent_password": {"geheim"}, "parent_direct": {"wsus.example.local\r\n10.0.0.0/8, 192.0.2.7"}}
	expectFlash(t, env.post(t, "/settings/parent", form), "ok=saved")
	parent := env.live.Values().Proxy.Parent
	if parent.Address != "proxy.example.org" || parent.Port != 8080 || parent.Password != "geheim" || len(parent.Direct) != 3 {
		t.Fatalf("parent = %+v", parent)
	}
	conf := env.conf(t)
	if !strings.Contains(conf, "cache_peer proxy.example.org parent 8080 0 no-query no-digest default name=sg_parent login=svc:geheim") ||
		!strings.Contains(conf, "never_direct allow all") {
		t.Fatalf("squid configuration:\n%s", conf)
	}
	if info, err := os.Stat(env.layout.ConfFile); err == nil && info.Mode().Perm()&0o004 != 0 && os.PathSeparator == '/' {
		t.Errorf("configuration is readable for others: %v", info.Mode())
	}

	// The page never shows the password, the file view hides it.
	page := env.do(t, http.MethodGet, "/settings?tab=parent", &env.admin, nil, nil).Body.String()
	if strings.Contains(page, "geheim") || !strings.Contains(page, `value="proxy.example.org"`) {
		t.Fatalf("parent tab shows the password or misses the address:\n%s", page)
	}
	if file := env.do(t, http.MethodGet, "/settings?tab=file", &env.admin, nil, nil).Body.String(); strings.Contains(file, "geheim") {
		t.Fatal("file view shows the password")
	}

	// An empty password keeps the stored one; without user name there is
	// no login.
	form.Set("parent_password", "")
	expectFlash(t, env.post(t, "/settings/parent", form), "ok=saved")
	if env.live.Values().Proxy.Parent.Password != "geheim" {
		t.Fatal("empty password did not keep the stored one")
	}
	form.Set("parent_username", "")
	expectFlash(t, env.post(t, "/settings/parent", form), "ok=saved")
	if p := env.live.Values().Proxy.Parent; p.Username != "" || p.Password != "" || strings.Contains(env.conf(t), "login=") {
		t.Fatalf("login not removed: %+v", p)
	}

	// Invalid values are refused and leave the stored ones.
	bad := url.Values{"parent_address": {"proxy.example.org"}, "parent_direct": {"not a destination!"}}
	if response := env.post(t, "/settings/parent", bad); response.Code != http.StatusBadRequest {
		t.Fatalf("invalid direct destination: %d", response.Code)
	}
	if len(env.live.Values().Proxy.Parent.Direct) != 3 {
		t.Fatal("invalid value was applied")
	}

	// A request Squid could not pass on after the last successful one
	// marks the tile; a later success clears it.
	ctx := context.Background()
	failed := store.LogEntry{Time: time.Now(), ClientIP: "192.0.2.20", ResultCode: "TCP_MISS", HTTPStatus: 503, Method: "GET",
		URL: "http://example.org/", Host: "example.org", MIME: "-", ErrCode: "ERR_CANNOT_FORWARD"}
	if _, err := env.store.Q().InsertLogEntry(ctx, failed); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(env.do(t, http.MethodGet, "/settings", &env.admin, nil, nil).Body.String(), "Forwarding disrupted") {
		t.Fatal("failure not shown")
	}
	ok := failed
	ok.Time, ok.HTTPStatus, ok.ErrCode = failed.Time.Add(time.Second), 200, "-"
	if _, err := env.store.Q().InsertLogEntry(ctx, ok); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(env.do(t, http.MethodGet, "/settings", &env.admin, nil, nil).Body.String(), "Forwarding disrupted") {
		t.Fatal("failure still shown after a successful request")
	}

	// An empty address switches forwarding off.
	expectFlash(t, env.post(t, "/settings/parent", url.Values{"parent_address": {""}}), "ok=saved")
	if env.live.Values().Proxy.Parent.Enabled() || strings.Contains(env.conf(t), "cache_peer") {
		t.Fatal("parent not switched off")
	}
}
