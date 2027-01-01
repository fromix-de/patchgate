package web

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/patchgate/internal/store"
)

// TestHostPageShowsWhatApplies builds a host in a group with an allow list
// and checks the list, the table "what applies", the check field and the
// approval from the check field.
func TestHostPageShowsWhatApplies(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	q := env.store.Q()
	expectFlash(t, env.post(t, "/settings/ports", url.Values{"port": {"443"}, "protocol": {"https"}}), "ok=saved")
	clientID, err := q.CreateClient(ctx, "203.0.113.20", "build01", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	groupID, err := q.CreateGroup(ctx, "Linux", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	presetID, err := q.CreatePreset(ctx, "Debian", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := q.AddPresetRule(ctx, presetID, "wildcard", ".debian.org", "", time.Now()); err != nil {
		t.Fatal(err)
	}
	host := "/clients/" + strconv.FormatInt(clientID, 10)
	group := "/groups/" + strconv.FormatInt(groupID, 10)
	expectFlash(t, env.post(t, group+"/members", url.Values{"client_id": {strconv.FormatInt(clientID, 10)},
		"return_to": {group + "?tab=members"}}), "tab=members")
	expectFlash(t, env.post(t, group+"/presets", url.Values{"preset": {strconv.FormatInt(presetID, 10)}}), "ok=saved")
	expectFlash(t, env.post(t, "/rules", url.Values{"target_type": {"client"}, "target_id": {strconv.FormatInt(clientID, 10)},
		"kind": {"domain"}, "value": {"registry.npmjs.org"}, "ttl": {"0"}}), "ok=rule_added")

	body := env.do(t, http.MethodGet, host, &env.viewer, nil, nil).Body.String()
	for _, want := range []string{
		`<span>build01</span>`, "build01", "Last 24 hours", "registry.npmjs.org", ".debian.org", `<a href="/presets/`, `<span class="chip tag list">Debian</span>`, "through group Linux",
		"May reach 2 destinations.", "1 from own rules, 0 through groups, 1 from allow lists.", "1 from own rules", "1 from allow lists",
		"Exceptions", "From allow lists",
		`name="check"`, "Access check: is this destination allowed for the host?",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("host page misses %q", want)
		}
	}

	body = env.do(t, http.MethodGet, host+"?check="+url.QueryEscape("https://deb.debian.org/debian/"), &env.viewer, nil, nil).Body.String()
	if !strings.Contains(body, `verdict-badge allowed`) || !strings.Contains(body, "List Debian through group Linux") {
		t.Error("check of an allow list destination is not shown as allowed with its source")
	}
	body = env.do(t, http.MethodGet, host+"?check=pypi.org", &env.admin, nil, nil).Body.String()
	if !strings.Contains(body, `verdict-badge blocked`) || !strings.Contains(body, `value="domain:pypi.org"`) ||
		!strings.Contains(body, `value="group:`+strconv.FormatInt(groupID, 10)+`"`) {
		t.Fatal("blocked check does not offer the approval")
	}
	expectFlash(t, env.post(t, "/rules", url.Values{"choice": {"domain:pypi.org"}, "target": {"group:" + strconv.FormatInt(groupID, 10)},
		"ttl": {"0"}, "return_to": {host + "?check=pypi.org"}}), "check=pypi.org")
	body = env.do(t, http.MethodGet, host+"?check=pypi.org", &env.viewer, nil, nil).Body.String()
	if !strings.Contains(body, `verdict-badge allowed`) || !strings.Contains(body, "Group Linux") {
		t.Error("approval from the check field did not allow the destination for the group")
	}
	body = env.do(t, http.MethodGet, host+"?check="+url.QueryEscape("bad host"), &env.viewer, nil, nil).Body.String()
	if !strings.Contains(body, "Invalid address") {
		t.Error("invalid check input not reported")
	}

	body = env.do(t, http.MethodGet, group, &env.viewer, nil, nil).Body.String()
	if !strings.Contains(body, `href="/clients/`+strconv.FormatInt(clientID, 10)+`">build01</a>`) {
		t.Error("group page does not list the member")
	}
	for _, want := range []string{"This group may reach 2 destinations.", "Exceptions", "From allow lists",
		`<a href="/presets/`, `name="tls" value="off" checked disabled`} {
		if !strings.Contains(body, want) {
			t.Errorf("group page misses %q", want)
		}
	}
	expectFlash(t, env.post(t, group+"/tls", url.Values{"tls": {"on"}}), "ok=saved")
	body = env.do(t, http.MethodGet, group, &env.admin, nil, nil).Body.String()
	if !strings.Contains(body, `name="tls" value="on" checked>`) {
		t.Error("group tls switch does not show the stored setting")
	}
	body = env.do(t, http.MethodGet, "/groups?q=lin", &env.viewer, nil, nil).Body.String()
	if !strings.Contains(body, ">Linux<") || !strings.Contains(body, "<span>1 host</span>") {
		t.Error("group list search does not find the group")
	}
	body = env.do(t, http.MethodGet, "/clients?q=nomatch", &env.viewer, nil, nil).Body.String()
	if !strings.Contains(body, "No matches.") {
		t.Error("host list search does not report no matches")
	}
}

func TestThemeCookieAndSideMenu(t *testing.T) {
	env := newTestEnv(t)
	body := env.do(t, http.MethodGet, "/rules", &env.viewer, nil, map[string]string{"Cookie": "sg_theme=dark"}).Body.String()
	if !strings.Contains(body, `<html lang="en" data-theme="dark">`) {
		t.Error("theme cookie not applied")
	}
	if !strings.Contains(body, `<a href="/rules" class="active" aria-current="page"><span>All rules</span>`) {
		t.Error("rules entry not active in the side menu")
	}
	if strings.Contains(body, `href="/settings`) || strings.Contains(body, `href="/users"`) {
		t.Error("wrong side menu entries for a viewer")
	}
	body = env.do(t, http.MethodGet, "/", &env.viewer, nil, map[string]string{"Cookie": `sg_theme="><script>`}).Body.String()
	if strings.Contains(body, "data-theme=") {
		t.Error("invalid theme cookie value used")
	}
}

// TestHostTableFiltersAndBulk checks the host table with its filters, the
// bulk change of group membership, the group cards and the side column of
// the host page.
func TestHostTableFiltersAndBulk(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	q := env.store.Q()
	web1, err := q.CreateClient(ctx, "203.0.113.31", "web1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	web2, err := q.CreateClient(ctx, "203.0.113.32", "web2", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := q.CreateClient(ctx, "203.0.113.33", "", time.Now()); err != nil {
		t.Fatal(err)
	}
	groupID, err := q.CreateGroup(ctx, "Web", "Webserver", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	presetID, err := q.CreatePreset(ctx, "Docker", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := q.AddPresetRule(ctx, presetID, "domain", "download.docker.com", "", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := q.AddStats(ctx, []store.LogEntry{
		{Time: time.Now(), ClientIP: "203.0.113.31", ResultCode: "TCP_DENIED", Method: "CONNECT", Host: "x.example", Denied: true},
	}); err != nil {
		t.Fatal(err)
	}
	group := strconv.FormatInt(groupID, 10)

	expectFlash(t, env.post(t, "/clients/bulk", url.Values{"client": {strconv.FormatInt(web1, 10), strconv.FormatInt(web2, 10)},
		"group_id": {group}, "action": {"add"}, "return_to": {"/clients?group=none"}}), "group=none")
	members, err := q.GroupMembers(ctx, groupID)
	if err != nil || len(members) != 2 {
		t.Fatalf("bulk add: %d members, %v", len(members), err)
	}
	expectFlash(t, env.post(t, "/groups/"+group+"/presets/toggle", url.Values{"preset_id": {strconv.FormatInt(presetID, 10)},
		"assign": {"1"}}), "ok=saved")

	body := env.do(t, http.MethodGet, "/clients", &env.viewer, nil, nil).Body.String()
	for _, want := range []string{"web1", "web2", "203.0.113.33", `href="/groups/` + group + `" title="Web">Web</a>`, "without group",
		`href="/log?client=203.0.113.31">1</a>`, "3 hosts · 1 without group"} {
		if !strings.Contains(body, want) {
			t.Errorf("host table misses %q", want)
		}
	}
	if strings.Contains(body, `name="client"`) {
		t.Error("viewer sees the bulk selection")
	}
	body = env.do(t, http.MethodGet, "/clients?group=none", &env.admin, nil, nil).Body.String()
	if !strings.Contains(body, "203.0.113.33") || strings.Contains(body, ">web1<") || !strings.Contains(body, `name="client"`) {
		t.Error("filter without group wrong")
	}
	body = env.do(t, http.MethodGet, "/clients?group="+group+"&q=web2", &env.viewer, nil, nil).Body.String()
	if !strings.Contains(body, ">web2<") || strings.Contains(body, ">web1<") {
		t.Error("group and search filter wrong")
	}

	body = env.do(t, http.MethodGet, "/groups", &env.viewer, nil, nil).Body.String()
	for _, want := range []string{`<table class="hosts groups">`, "Webserver", "web1, web2", `class="chip tag list" href="/presets/`, ">Docker</a>",
		`<tr class="ungrouped">`, `href="/clients?group=none"`} {
		if !strings.Contains(body, want) {
			t.Errorf("group table misses %q", want)
		}
	}

	host := "/clients/" + strconv.FormatInt(web1, 10)
	body = env.do(t, http.MethodGet, host, &env.admin, nil, nil).Body.String()
	if !strings.Contains(body, "through group Web") || !strings.Contains(body, "May reach 1 destination.") {
		t.Error("host page does not show the list through the group")
	}
	expectFlash(t, env.post(t, "/clients/bulk", url.Values{"client": {strconv.FormatInt(web1, 10)},
		"group_id": {group}, "action": {"remove"}}), "ok=saved")
	expectFlash(t, env.post(t, host+"/groups/add", url.Values{"group_id": {group}, "return_to": {host}}), "ok=saved")
	expectFlash(t, env.post(t, host+"/presets/toggle", url.Values{"preset_id": {strconv.FormatInt(presetID, 10)},
		"assign": {"1"}, "return_to": {host}}), "ok=saved")
	assigned, err := q.AssignedPresetIDs(ctx, store.ClientTarget(web1))
	if err != nil || len(assigned) != 1 {
		t.Fatalf("direct list not assigned: %v %v", assigned, err)
	}
	if response := env.post(t, "/clients/bulk", url.Values{"client": {strconv.FormatInt(web1, 10)},
		"group_id": {group}, "action": {"drop"}}); !strings.Contains(response.Header().Get("Location"), "err=") {
		t.Error("unknown bulk action accepted")
	}
}

// TestHostResolveAnswersWithMessage checks that the reverse lookup button
// returns to the host page with a message, whatever the test resolver
// answers, and that viewers may not use it.
func TestHostResolveAnswersWithMessage(t *testing.T) {
	env := newTestEnv(t)
	clientID, err := env.store.Q().CreateClient(context.Background(), "203.0.113.61", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	host := "/clients/" + strconv.FormatInt(clientID, 10)
	response := env.post(t, host+"/ptr", url.Values{})
	location := response.Header().Get("Location")
	if response.Code != http.StatusSeeOther || !strings.HasPrefix(location, host+"?") ||
		!(strings.Contains(location, "ok=ptr_") || strings.Contains(location, "err=ptr_failed")) {
		t.Errorf("resolve answered %d %q", response.Code, location)
	}
	if response := env.post(t, "/clients/999999/ptr", url.Values{}); response.Code != http.StatusNotFound {
		t.Errorf("unknown host: status %d", response.Code)
	}
	page := env.do(t, http.MethodGet, host, &env.viewer, nil, nil).Body.String()
	if strings.Contains(page, host+"/ptr") || !strings.Contains(page, "no DNS name (PTR)") {
		t.Error("viewer page shows the button or lacks the missing-name hint")
	}
}

func TestGroupListAssignsLists(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	q := env.store.Q()
	now := time.Now()
	web, err := q.CreateGroup(ctx, "Web", "", now)
	if err != nil {
		t.Fatal(err)
	}
	db, err := q.CreateGroup(ctx, "Datenbank", "", now)
	if err != nil {
		t.Fatal(err)
	}
	debian, err := q.CreatePreset(ctx, "Debian", "", now)
	if err != nil {
		t.Fatal(err)
	}
	webID, dbID, presetID := strconv.FormatInt(web, 10), strconv.FormatInt(db, 10), strconv.FormatInt(debian, 10)

	body := env.do(t, http.MethodGet, "/groups", &env.admin, nil, nil).Body.String()
	for _, want := range []string{`action="/groups/` + webID + `/presets/toggle"`, `form="groups-bulk" name="group" value="` + dbID + `"`,
		`aria-current="page"><span>Groups</span>`} {
		if !strings.Contains(body, want) {
			t.Errorf("group list misses %q", want)
		}
	}
	// A list added in place returns to the filtered list.
	expectFlash(t, env.post(t, "/groups/"+webID+"/presets/toggle",
		url.Values{"preset_id": {presetID}, "assign": {"1"}, "return_to": {"/groups?list=none"}}), "/groups?list=none&ok=saved")
	body = env.do(t, http.MethodGet, "/groups?list=none", &env.admin, nil, nil).Body.String()
	if strings.Contains(body, `href="/groups/`+webID+`"`) || !strings.Contains(body, `href="/groups/`+dbID+`"`) {
		t.Error("list filter wrong")
	}
	body = env.do(t, http.MethodGet, "/groups?list="+presetID, &env.admin, nil, nil).Body.String()
	if !strings.Contains(body, `href="/groups/`+webID+`"`) || strings.Contains(body, `href="/groups/`+dbID+`"`) {
		t.Error("filter by list wrong")
	}
	if !strings.Contains(body, `aria-label="Remove list Debian from the group"`) {
		t.Error("assigned list has no remove button")
	}
	// The remove button returns to the list as well.
	expectFlash(t, env.post(t, "/groups/"+webID+"/presets/toggle",
		url.Values{"preset_id": {presetID}, "assign": {"0"}, "return_to": {"/groups"}}), "/groups?ok=saved")
	if assigned, _ := q.AssignedPresetIDs(ctx, store.GroupTarget(web)); len(assigned) != 0 {
		t.Errorf("list not removed: %v", assigned)
	}

	bulk := url.Values{"group": {webID, dbID}, "preset_id": {presetID}, "action": {"add"}, "return_to": {"/groups"}}
	expectFlash(t, env.post(t, "/groups/bulk", bulk), "ok=saved")
	for _, id := range []int64{web, db} {
		if assigned, _ := q.AssignedPresetIDs(ctx, store.GroupTarget(id)); len(assigned) != 1 {
			t.Errorf("group %d: assigned = %v", id, assigned)
		}
	}
	bulk.Set("action", "remove")
	expectFlash(t, env.post(t, "/groups/bulk", bulk), "ok=saved")
	if assigned, _ := q.AssignedPresetIDs(ctx, store.GroupTarget(web)); len(assigned) != 0 {
		t.Errorf("not removed: %v", assigned)
	}
	bulk.Set("action", "nope")
	expectFlash(t, env.post(t, "/groups/bulk", bulk), "err=")
	viewer := env.do(t, http.MethodPost, "/groups/bulk", &env.viewer, cloneWith(bulk, webui.CSRFField, env.browsers.Token(env.viewer.Username)), nil)
	if viewer.Code != http.StatusForbidden {
		t.Errorf("viewer bulk: %d", viewer.Code)
	}
}
