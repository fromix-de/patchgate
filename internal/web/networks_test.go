package web

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/store"
)

// TestNetworkApproval approves a network and checks that its hosts reach the
// destinations of the group without being members one by one.
func TestNetworkApproval(t *testing.T) {
	env := newTestEnv(t)
	ctx, q, now := context.Background(), env.store.Q(), time.Now()
	clientID, err := q.CreateClient(ctx, "203.0.113.5", "", now)
	if err != nil {
		t.Fatal(err)
	}
	group, err := q.CreateGroup(ctx, "Office", "", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := q.PutRule(ctx, store.GroupTarget(group), rule.Domain, "example.com", rule.Override{}, false, time.Time{}, "admin", now); err != nil {
		t.Fatal(err)
	}
	if err := q.PutPort(ctx, store.Port{Port: 443, Protocol: rule.ProtocolHTTPS}); err != nil {
		t.Fatal(err)
	}
	id := strconv.FormatInt(group, 10)
	response := env.post(t, "/networks", url.Values{"network": {"203.0.113.0/24"}, "name": {"Lab"}, "group": {id}, "excluded": {"203.0.113.0"}, "ttl": {"0"}})
	if location := response.Header().Get("Location"); !strings.Contains(location, "ok=saved") {
		t.Fatalf("approve: %d %s", response.Code, location)
	}
	members, err := os.ReadFile(filepath.FromSlash(path.Join(env.layout.WhitelistDir, "group_"+id+"_members.txt")))
	if err != nil || !strings.Contains(string(members), "203.0.113.128/25\n") || strings.Contains(string(members), "203.0.113.0\n") {
		t.Errorf("members = %q, %v", members, err)
	}
	missing := regexp.MustCompile(`>\s*[a-z_]+\.[a-z_]+\s*<|%!`)
	pages := map[string]string{"/clients/" + strconv.FormatInt(clientID, 10): "/networks/1", "/groups/" + id: "/networks/1", "/groups": "/networks/1",
		"/networks": "Lab", "/networks/1": "Office", "/approve/" + strconv.FormatInt(env.entryID, 10): "203.0.113.0/24", "/clients": "Office", "/": "", "/log/open": ""}
	for page, want := range pages {
		response := env.do(t, http.MethodGet, page, &env.admin, nil, nil)
		body := response.Body.String()
		if response.Code != http.StatusOK || !strings.Contains(body, want) || strings.Contains(body, "%!") {
			t.Errorf("%s: %d, missing %q", page, response.Code, want)
		}
		if strings.HasPrefix(page, "/networks") {
			if found := missing.FindString(body); found != "" {
				t.Errorf("%s: missing text %q", page, found)
			}
		}
	}
	// An exception for the group is possible although the host is no member.
	expectFlash(t, env.post(t, "/approve/"+strconv.FormatInt(env.entryID, 10), url.Values{"choice": {"wildcard:.debian.org"},
		"decision": {"group:" + id}, "ttl_group:" + id: {"0"}}), "ok=approved")
	if response := env.post(t, "/networks/1/delete", url.Values{}); !strings.Contains(response.Header().Get("Location"), "ok=deleted") {
		t.Fatalf("delete: %s", response.Header().Get("Location"))
	}
	if conf, err := os.ReadFile(filepath.FromSlash(env.layout.ConfFile)); err != nil || strings.Contains(string(conf), "sg_group_"+id) {
		t.Errorf("the withdrawn network is still allowed: %v\n%s", err, conf)
	}
}
