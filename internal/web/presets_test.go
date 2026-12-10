package web

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fromix-de/patchgate/internal/store"
)

// TestPresetListFiltersAndSearches checks the columns "used by", the filter
// assigned / not assigned and the search in names and entries.
func TestPresetListFiltersAndSearches(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	q := env.store.Q()
	now := time.Now()
	groupID, err := q.CreateGroup(ctx, "Builders", "", now)
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"10.0.0.41", "10.0.0.42"} {
		clientID, err := q.CreateClient(ctx, address, "", now)
		if err != nil {
			t.Fatal(err)
		}
		if err := q.AddMember(ctx, groupID, clientID); err != nil {
			t.Fatal(err)
		}
	}
	used, err := q.CreatePreset(ctx, "Zebra mirrors", "", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.AddPresetRule(ctx, used, "domain", "mirror.zebra.example", "", now); err != nil {
		t.Fatal(err)
	}
	if err := q.SetAssignment(ctx, store.GroupTarget(groupID), used, true, "admin", now); err != nil {
		t.Fatal(err)
	}
	if _, err := q.CreatePreset(ctx, "Zebra spare", "", now); err != nil {
		t.Fatal(err)
	}

	page := env.do(t, http.MethodGet, "/presets?q=zebra", &env.viewer, nil, nil).Body.String()
	for _, want := range []string{"Zebra mirrors", "Zebra spare", `chip tag group" href="/groups/` + strconv.FormatInt(groupID, 10) + `">Builders <span class="count">2</span>`,
		"not assigned", `value="assigned"`, `<small class="count">1</small>`} {
		if !strings.Contains(page, want) {
			t.Errorf("list misses %q", want)
		}
	}
	if strings.Contains(page, "New allow list") {
		t.Error("viewer sees the create form")
	}
	page = env.do(t, http.MethodGet, "/presets?q=zebra&show=assigned", &env.viewer, nil, nil).Body.String()
	if !strings.Contains(page, "Zebra mirrors") || strings.Contains(page, "Zebra spare") {
		t.Error("filter assigned shows the wrong lists")
	}
	page = env.do(t, http.MethodGet, "/presets?q=mirror.zebra", &env.viewer, nil, nil).Body.String()
	if !strings.Contains(page, "Zebra mirrors") || strings.Contains(page, "Zebra spare") {
		t.Error("search does not match entries")
	}
	page = env.do(t, http.MethodGet, "/presets?q=nothing-matches-this", &env.viewer, nil, nil).Body.String()
	if !strings.Contains(page, "No allow list matches the filter.") {
		t.Error("empty search result not explained")
	}
}

// TestPresetPageAssignsGroupsAndHosts assigns a list from its own page and
// checks the sentence about destinations and hosts.
func TestPresetPageAssignsGroupsAndHosts(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	q := env.store.Q()
	now := time.Now()
	groupID, err := q.CreateGroup(ctx, "Office", "", now)
	if err != nil {
		t.Fatal(err)
	}
	member, err := q.CreateClient(ctx, "10.0.0.51", "", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.AddMember(ctx, groupID, member); err != nil {
		t.Fatal(err)
	}
	single, err := q.CreateClient(ctx, "10.0.0.52", "kiosk", now)
	if err != nil {
		t.Fatal(err)
	}
	presetID, err := q.CreatePreset(ctx, "Office tools", "", now)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"a.example", "b.example"} {
		if err := q.AddPresetRule(ctx, presetID, "domain", value, "", now); err != nil {
			t.Fatal(err)
		}
	}
	path := "/presets/" + strconv.FormatInt(presetID, 10)
	page := env.do(t, http.MethodGet, path, &env.admin, nil, nil).Body.String()
	if !strings.Contains(page, "Allows 2 destinations.") || !strings.Contains(page, "Applies to no host yet.") ||
		!strings.Contains(page, `value="group:`+strconv.FormatInt(groupID, 10)+`"`) {
		t.Error("unassigned list page is incomplete")
	}

	expectFlash(t, env.post(t, path+"/assign", url.Values{"target": {"group:" + strconv.FormatInt(groupID, 10)}, "assign": {"1"}}), "ok=saved")
	expectFlash(t, env.post(t, path+"/assign", url.Values{"target": {"client:" + strconv.FormatInt(single, 10)}, "assign": {"1"}}), "ok=saved")
	expectFlash(t, env.post(t, path+"/assign", url.Values{"target": {"group:x"}, "assign": {"1"}}), "err=invalid_input")
	if response := env.post(t, path+"/assign", url.Values{"target": {"client:999999"}, "assign": {"1"}}); response.Code != http.StatusNotFound {
		t.Errorf("unknown host: status %d", response.Code)
	}

	page = env.do(t, http.MethodGet, path, &env.admin, nil, nil).Body.String()
	for _, want := range []string{"Applies to 2 hosts.", `action="/groups/` + strconv.FormatInt(groupID, 10) + `/presets/toggle"`,
		`action="/clients/` + strconv.FormatInt(single, 10) + `/presets/toggle"`, ">kiosk</a>"} {
		if !strings.Contains(page, want) {
			t.Errorf("assigned list page misses %q", want)
		}
	}
	if strings.Contains(page, `value="group:`+strconv.FormatInt(groupID, 10)+`"`) {
		t.Error("assigned group is still offered")
	}
}

func TestParseAssignTarget(t *testing.T) {
	cases := map[string]store.Target{"group:3": store.GroupTarget(3), "client:7": store.ClientTarget(7)}
	for value, want := range cases {
		if got, err := parseAssignTarget(value); err != nil || got != want {
			t.Errorf("%q = %+v, %v", value, got, err)
		}
	}
	for _, value := range []string{"", "group", "group:0", "user:1", "client:-2"} {
		if _, err := parseAssignTarget(value); err == nil {
			t.Errorf("%q accepted", value)
		}
	}
}
