package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	coresettings "github.com/fromix-de/libgate/settings"
	"github.com/fromix-de/patchgate/internal/store"
)

func notifyForm() url.Values {
	return url.Values{
		"enabled":    {"1"},
		"recipients": {" it@example.org, soc@example.org "},
		"time":       {"06:30"},
		"event":      {"squid_config", "new_hosts"},
		"subject":    {"{product} on {hostname}: summary of {date} ({count})"},
		"body":       {"Hallo,\r\n{events}"},
	}
}

func TestNotificationTabShowsDefaults(t *testing.T) {
	env := newTestEnv(t)
	page := env.do(t, http.MethodGet, "/settings?tab=notifications", &env.admin, nil, nil).Body.String()
	for _, want := range []string{"127.0.0.1:25", `name="event" value="new_hosts" checked`, "{product} on {hostname}",
		"{system_events}", `placeholder="patchgate@proxy01"`} {
		if !strings.Contains(page, want) {
			t.Errorf("notifications tab misses %q", want)
		}
	}
}

func TestNotificationSettingsAreSaved(t *testing.T) {
	env := newTestEnv(t)
	expectFlash(t, env.post(t, "/settings/notifications", notifyForm()), "ok=saved")
	n := env.live.Values().Notify
	if !n.Enabled || len(n.Recipients) != 2 || n.Time != "06:30" || strings.Join(n.Events, ",") != "new_hosts,squid_config" {
		t.Fatalf("notify = %+v", n)
	}
	if n.Subject != "" || n.Body != "Hallo,\n{events}" {
		t.Errorf("default subject not stored empty or body changed: %q %q", n.Subject, n.Body)
	}
	// Switching on marks the last scheduled time as done: no e-mail now.
	if err := env.store.Q().RecordSystemEvent(context.Background(), store.EventSquidConfig, "parse", time.Now().Add(-25*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := env.notifier.Run(context.Background()); err != nil || len(env.mails) != 0 {
		t.Fatalf("run after switching on: %v, %d mails", err, len(env.mails))
	}

	bad := notifyForm()
	bad.Set("body", "{hostnme}")
	if response := env.post(t, "/settings/notifications", bad); response.Code != http.StatusBadRequest ||
		!strings.Contains(response.Body.String(), "{hostnme}") {
		t.Errorf("unknown placeholder: %d", response.Code)
	}
	bad = notifyForm()
	bad.Set("recipients", "it@example.org, IT <soc@example.org>")
	if response := env.post(t, "/settings/notifications", bad); response.Code != http.StatusBadRequest {
		t.Errorf("address with display name: %d", response.Code)
	}

	expectFlash(t, env.post(t, "/settings/notifications/reset", notifyForm()), "ok=saved")
	if body := env.live.Values().Notify.Body; body != "" {
		t.Errorf("body after reset = %q", body)
	}
}

func TestNotificationPreviewAndTestMail(t *testing.T) {
	env := newTestEnv(t)
	page := env.post(t, "/settings/notifications/preview", notifyForm()).Body.String()
	for _, want := range []string{`<details class="advanced" open>`, "Hallo,", "srv-backup (192.0.2.23)", "Squid rejected or did not load the configuration"} {
		if !strings.Contains(page, want) {
			t.Errorf("preview misses %q", want)
		}
	}
	if env.live.Values().Notify.Enabled {
		t.Error("preview saved the form")
	}

	if response := env.post(t, "/settings/notifications/test", notifyForm()); response.Code != http.StatusOK {
		t.Fatalf("test mail: %d", response.Code)
	}
	if len(env.mails) != 1 || !strings.HasPrefix(env.mails[0].Message.Subject, "[Test] ") ||
		env.mails[0].From != "patchgate@proxy01" || len(env.mails[0].To) != 2 {
		t.Fatalf("mails = %+v", env.mails)
	}
	env.mailErr = errors.New("connect to 127.0.0.1:25: connection refused")
	response := env.post(t, "/settings/notifications/test", notifyForm())
	if response.Code != http.StatusBadGateway || !strings.Contains(response.Body.String(), "connection refused") {
		t.Errorf("failed test mail: %d", response.Code)
	}
}

func TestOverviewShowsFailedSummary(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	expectFlash(t, env.post(t, "/settings/notifications", notifyForm()), "ok=saved")
	// Pretend the last summary is a day older, with an event in between.
	slot, err := coresettings.LastSlot(time.Now(), "06:30", env.live.Location())
	if err != nil {
		t.Fatal(err)
	}
	if err := env.store.Q().SetMeta(ctx, "notify.last_sent", ""); err != nil {
		t.Fatal(err)
	}
	if err := env.store.Q().RecordSystemEvent(ctx, store.EventSquidConfig, "parse", slot.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	env.mailErr = errors.New("connection refused")
	if err := env.notifier.Run(ctx); err == nil {
		t.Fatal("failed delivery not reported")
	}
	if overview := env.do(t, http.MethodGet, "/?view=overview", &env.admin, nil, nil).Body.String(); !strings.Contains(overview, "A notification could not be sent") {
		t.Error("overview does not show the failed summary")
	}
	env.mailErr = nil
	if err := env.notifier.Run(ctx); err != nil || len(env.mails) != 1 {
		t.Fatalf("retry: %v, %d mails", err, len(env.mails))
	}
	if overview := env.do(t, http.MethodGet, "/?view=overview", &env.admin, nil, nil).Body.String(); strings.Contains(overview, "A notification could not be sent") {
		t.Error("overview still shows the failed summary")
	}
}
