package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	core "github.com/fromix-de/libgate/store"
	"github.com/fromix-de/patchgate/internal/store"
)

// TestSetupReplacesOverview checks that administrators see the checklist
// until the required steps are done, that viewers see the overview with its
// states without traffic, and that the firewall step is confirmed, recorded
// and revoked.
func TestSetupReplacesOverview(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	// The test environment holds one log entry; the checklist starts
	// without traffic.
	if _, err := env.store.Q().DeleteLogEntriesBefore(ctx, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	body := env.do(t, http.MethodGet, "/", &env.admin, nil, nil).Body.String()
	for _, want := range []string{"Commissioning", "Point the clients to the proxy", "No request received yet",
		`data-poll="/setup/progress"`, "Block direct internet access of the clients", "/?view=overview"} {
		if !strings.Contains(body, want) {
			t.Errorf("checklist misses %q", want)
		}
	}
	if !strings.Contains(body, `<a href="/setup"><span>Commissioning</span><span class="nav-badge soon">`) {
		t.Error("side menu misses the commissioning with its open steps")
	}
	if !strings.Contains(body, `data-search="Commissioning Commissioning checklist`) {
		t.Error("search misses the commissioning")
	}
	if strings.Contains(body, "Check the access list of the proxy") {
		t.Error("checklist names the access list without the system module")
	}
	overview := env.do(t, http.MethodGet, "/?view=overview", &env.admin, nil, nil).Body.String()
	for _, want := range []string{"Requests today", "No blocks yet", "No evaluation yet", "Hosts appear with their first request", `href="/setup"`} {
		if !strings.Contains(overview, want) {
			t.Errorf("overview without traffic misses %q", want)
		}
	}
	viewer := env.do(t, http.MethodGet, "/", &env.viewer, nil, nil).Body.String()
	if strings.Contains(viewer, `href="/setup"`) {
		t.Error("a viewer sees the commissioning")
	}
	if strings.Contains(viewer, "Point the clients to the proxy") || !strings.Contains(viewer, "No request received yet") {
		t.Error("a viewer does not see the overview without traffic")
	}
	if response := env.do(t, http.MethodGet, "/setup", &env.viewer, nil, nil); response.Code != http.StatusForbidden {
		t.Errorf("viewer opens the checklist: %d", response.Code)
	}
	if progress := env.do(t, http.MethodGet, "/setup/progress", &env.admin, nil, nil).Body.String(); progress != "0" {
		t.Errorf("progress = %q, want 0", progress)
	}

	response := env.post(t, "/setup/firewall", url.Values{"confirm": {"1"}})
	if response.Code != http.StatusSeeOther {
		t.Fatalf("confirm: %d %s", response.Code, response.Body.String())
	}
	if page := env.do(t, http.MethodGet, "/setup", &env.admin, nil, nil).Body.String(); !strings.Contains(page, "Confirmed by admin") {
		t.Error("checklist does not show the confirmation")
	}
	audit, err := env.store.Q().ListAudit(ctx, core.AuditFilter{}, 0, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(audit) == 0 || audit[0].Action != "setup.confirm" {
		t.Errorf("confirmation not audited: %+v", audit)
	}

	q := env.store.Q()
	now := time.Now()
	if _, err := q.CreateClient(ctx, "203.0.113.20", "", now); err != nil {
		t.Fatal(err)
	}
	groupID, err := q.CreateGroup(ctx, "Server", "", now)
	if err != nil {
		t.Fatal(err)
	}
	presetID, err := q.CreatePreset(ctx, "Debian", "", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.SetAssignment(ctx, store.GroupTarget(groupID), presetID, true, "admin", now); err != nil {
		t.Fatal(err)
	}
	if body := env.do(t, http.MethodGet, "/", &env.admin, nil, nil).Body.String(); strings.Contains(body, "Point the clients to the proxy") {
		t.Error("checklist shown although the required steps are done")
	}

	env.post(t, "/setup/firewall", url.Values{"confirm": {"0"}})
	if body := env.do(t, http.MethodGet, "/", &env.admin, nil, nil).Body.String(); !strings.Contains(body, "Confirm implementation") {
		t.Error("checklist not shown again after the confirmation was revoked")
	}
}

func TestProxyAddress(t *testing.T) {
	for _, c := range []struct{ listen, service, address, port string }{
		{"3128", "192.0.2.1", "192.0.2.1:3128", "3128"},
		{"198.51.100.2:8080", "192.0.2.1", "198.51.100.2:8080", "8080"},
		{"198.51.100.2:8080 [2001:db8::2]:8080", "192.0.2.1", "198.51.100.2:8080", "8080"},
		{"3128", "", "", "3128"},
		{"", "192.0.2.1", "192.0.2.1:3128", "3128"},
	} {
		address, port := proxyAddress(c.listen, c.service)
		if address != c.address || port != c.port {
			t.Errorf("proxyAddress(%q, %q) = %q, %q; want %q, %q", c.listen, c.service, address, port, c.address, c.port)
		}
	}
}
