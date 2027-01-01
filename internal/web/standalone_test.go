package web

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
)

// TestStandaloneWithoutSystemModule: on a plain OpenBSD patchGate runs
// without the system module of gateOS (the test environment loads no
// module). Menus, overview, users and checklist offer nothing that needs
// gateOS, and the system pages are not reachable.
func TestStandaloneWithoutSystemModule(t *testing.T) {
	env := newTestEnv(t)
	settings := env.do(t, http.MethodGet, "/settings", &env.admin, nil, nil).Body.String()
	menu := regexp.MustCompile(`(?s)<nav class="settings-menu".*?</nav>`).FindString(settings)
	if menu == "" {
		t.Fatal("settings menu missing")
	}
	for _, unwanted := range []string{"/modules/system", "Access lists", "System accounts", "Interfaces and roles", "Routing"} {
		if strings.Contains(menu, unwanted) {
			t.Errorf("settings menu offers %q without the system module", unwanted)
		}
	}
	network := regexp.MustCompile(`(?s)<summary><span>Network</span>.*?</details>`).FindString(menu)
	operation := regexp.MustCompile(`(?s)<summary><span>Operation</span>.*?</details>`).FindString(menu)
	if !strings.Contains(network, `href="/settings?tab=parent"`) || !strings.Contains(operation, `href="/settings?tab=file"`) {
		t.Errorf("parent proxy or expert view missing:\n%s", menu)
	}
	if !strings.Contains(menu, `href="/users"`) {
		t.Error("users missing")
	}
	if strings.Contains(settings, `href="/modules/system`) {
		t.Error("settings overview links to system pages")
	}

	users := env.do(t, http.MethodGet, "/users", &env.admin, nil, nil).Body.String()
	if strings.Contains(users, `name="system_account"`) || strings.Contains(users, `href="/modules/system/accounts"`) {
		t.Error("users page offers system accounts without the system module")
	}

	for _, path := range []string{"/modules/system/", "/modules/system/access", "/modules/system/accounts", "/modules/system/maintenance"} {
		if code := env.do(t, http.MethodGet, path, &env.admin, nil, nil).Code; code != http.StatusNotFound {
			t.Errorf("GET %s: %d, want 404", path, code)
		}
	}

	overview := env.do(t, http.MethodGet, "/?view=overview", &env.admin, nil, nil).Body.String()
	if strings.Contains(overview, "/modules/system") {
		t.Error("overview links to system pages")
	}
}
