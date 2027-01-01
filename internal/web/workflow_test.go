package web

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	core "github.com/fromix-de/libgate/store"
	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/patchgate/internal/anomaly"
	"github.com/fromix-de/patchgate/internal/config"
	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/store"
)

func TestOverviewShowsTasksAndMatrix(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	q := env.store.Q()
	now := time.Now()
	groupID, err := q.CreateGroup(ctx, "Webserver", "", now)
	if err != nil {
		t.Fatal(err)
	}
	presetID, err := q.CreatePreset(ctx, "Debian", "", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := q.CreateClient(ctx, "203.0.113.9", "neu", now); err != nil {
		t.Fatal(err)
	}
	response := env.do(t, http.MethodGet, "/?view=overview", &env.admin, nil, nil)
	if response.Code != http.StatusOK {
		t.Fatalf("GET /: %d %s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	for _, want := range []string{
		"Anomalies", "Increase in blocked requests", "open tasks", "Requested by", "deb.debian.org",
		"Hosts not assigned to a group", `<a href="/clients/`, "System and settings", `aria-controls="drawer-flow"`, "Requests today",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("overview misses %q", want)
		}
	}

	if strings.Contains(body, "/presets/toggle") {
		t.Error("overview still offers list assignments")
	}

	toggle := "/groups/" + strconv.FormatInt(groupID, 10) + "/presets/toggle"
	preset := strconv.FormatInt(presetID, 10)
	expectFlash(t, env.post(t, toggle, url.Values{"preset_id": {preset}, "assign": {"1"}}), "ok=saved")
	assigned, err := q.AssignedPresetIDs(ctx, store.GroupTarget(groupID))
	if err != nil || len(assigned) != 1 || assigned[0] != presetID {
		t.Fatalf("assigned = %v, %v", assigned, err)
	}
	expectFlash(t, env.post(t, toggle, url.Values{"preset_id": {preset}, "assign": {"0"}}), "ok=saved")
	if assigned, _ := q.AssignedPresetIDs(ctx, store.GroupTarget(groupID)); len(assigned) != 0 {
		t.Fatalf("assignment not removed: %v", assigned)
	}
	if response := env.do(t, http.MethodPost, toggle, &env.viewer,
		url.Values{"preset_id": {preset}, "assign": {"1"}, webui.CSRFField: {env.browsers.Token(env.viewer.Username)}}, nil); response.Code != http.StatusForbidden {
		t.Fatalf("viewer toggle: %d", response.Code)
	}
}

func TestApprovalIntoNewListAssignsGroup(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	q := env.store.Q()
	now := time.Now()
	clientID, err := q.CreateClient(ctx, "203.0.113.5", "", now)
	if err != nil {
		t.Fatal(err)
	}
	groupID, err := q.CreateGroup(ctx, "Debian-Server", "", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.AddMember(ctx, groupID, clientID); err != nil {
		t.Fatal(err)
	}
	if err := q.PutPort(ctx, store.Port{Port: 443, Protocol: "https"}); err != nil {
		t.Fatal(err)
	}
	target := "/approve/" + strconv.FormatInt(env.entryID, 10)
	page := env.do(t, http.MethodGet, target, &env.admin, nil, nil).Body.String()
	for _, want := range []string{`value="group:` + strconv.FormatInt(groupID, 10) + `"`, `value="client"`, `value="new"`, `value="ignore"`} {
		if !strings.Contains(page, want) {
			t.Errorf("dialog misses %q", want)
		}
	}
	expectFlash(t, env.post(t, target, url.Values{
		"choice": {"wildcard:.debian.org"}, "decision": {"list"}, "list": {"new"}, "new_preset": {"Debian"},
		"new_assign": {"group:" + strconv.FormatInt(groupID, 10)},
	}), "ok=approved")
	preset, err := q.PresetByName(ctx, "Debian")
	if err != nil {
		t.Fatal(err)
	}
	rules, err := q.PresetRules(ctx, preset.ID)
	if err != nil || len(rules) != 1 || rules[0].Kind != rule.Wildcard || rules[0].Value != ".debian.org" {
		t.Fatalf("preset rules = %+v, %v", rules, err)
	}
	assigned, err := q.AssignedPresetIDs(ctx, store.GroupTarget(groupID))
	if err != nil || len(assigned) != 1 || assigned[0] != preset.ID {
		t.Fatalf("assigned = %v, %v", assigned, err)
	}
	// Now allowed, so the block is no longer undecided.
	if open := env.do(t, http.MethodGet, "/log/open", &env.admin, nil, nil).Body.String(); strings.Contains(open, "deb.debian.org") {
		t.Error("allowed destination still listed as undecided")
	}
	// The list now applies to the host and is preselected.
	page = env.do(t, http.MethodGet, target, &env.admin, nil, nil).Body.String()
	if !strings.Contains(page, `value="preset:`+strconv.FormatInt(preset.ID, 10)+`" selected`) {
		t.Error("assigned list not suggested")
	}
	// A list that does not apply to the host is offered as well; without a
	// list, or without a decision, nothing is saved.
	extraID, err := q.CreatePreset(ctx, "Extra", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if page = env.do(t, http.MethodGet, target, &env.admin, nil, nil).Body.String(); !strings.Contains(page, `<option value="preset:`+strconv.FormatInt(extraID, 10)+`">Extra`) {
		t.Error("other list not offered in the selection field")
	}
	other := url.Values{"choice": {"domain:deb.debian.org"}, "decision": {"list"}, "list": {""}}
	expectFlash(t, env.post(t, target, other), "err=")
	expectFlash(t, env.post(t, target, url.Values{"choice": {"domain:deb.debian.org"}, "list": {"new"}, "new_preset": {"X"}}), "err=")
	other.Set("list", "preset:"+strconv.FormatInt(extraID, 10))
	expectFlash(t, env.post(t, target, other), "ok=approved")
	// Each exception row has its own lifetime fields.
	group := "group:" + strconv.FormatInt(groupID, 10)
	expectFlash(t, env.post(t, target, url.Values{"choice": {"domain:deb.debian.org"}, "decision": {group},
		"ttl_client": {"0"}, "ttl_" + group: {"custom"}, "custom_amount_" + group: {"2"}, "custom_unit_" + group: {"h"}}), "ok=approved")
	groupRules, err := q.ListRules(ctx, store.RuleFilter{GroupID: groupID}, time.Now())
	if err != nil || len(groupRules) != 1 || groupRules[0].ExpiresAt.IsZero() {
		t.Fatalf("group exception = %+v, %v", groupRules, err)
	}
	if rules, err := q.PresetRules(ctx, extraID); err != nil || len(rules) != 1 || rules[0].Value != "deb.debian.org" {
		t.Fatalf("other list rules = %+v, %v", rules, err)
	}
	// A group of another host can not be used.
	expectFlash(t, env.post(t, target, url.Values{"choice": {"domain:deb.debian.org"}, "decision": {"group:999"}, "ttl_group:999": {"0"}}), "err=")
}

func TestIgnoreAndTakeBack(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	target := "/approve/" + strconv.FormatInt(env.entryID, 10)
	if page := env.do(t, http.MethodGet, target+"?decision=ignore", &env.admin, nil, nil).Body.String(); !strings.Contains(page, `value="ignore" checked`) {
		t.Error("ignore not preselected")
	}
	ignore := url.Values{"choice": {"url:https://deb.debian.org/"}, "decision": {"ignore"}, "ignore_scope": {"all"}}
	expectFlash(t, env.post(t, target, ignore), "err=")
	ignore.Set("choice", "wildcard:.debian.org")
	ignore.Set("ignore_note", "mirror test")
	expectFlash(t, env.post(t, target, ignore), "ok=ignored")

	open := env.do(t, http.MethodGet, "/log/open", &env.admin, nil, nil).Body.String()
	if strings.Contains(open, `<td class="mono url">deb.debian.org</td>`) {
		t.Error("ignored destination listed as undecided")
	}
	ignored := env.do(t, http.MethodGet, "/ignored", &env.viewer, nil, nil)
	if ignored.Code != http.StatusOK || !strings.Contains(ignored.Body.String(), ".debian.org") || !strings.Contains(ignored.Body.String(), "mirror test") {
		t.Fatalf("GET /ignored: %d", ignored.Code)
	}
	entries, err := env.store.Q().ListIgnored(ctx)
	if err != nil || len(entries) != 1 || !entries[0].AllHosts() {
		t.Fatalf("ignored = %+v, %v", entries, err)
	}
	expectFlash(t, env.post(t, "/ignored/"+strconv.FormatInt(entries[0].ID, 10)+"/delete", url.Values{}), "ok=unignored")
	open = env.do(t, http.MethodGet, "/log/open", &env.admin, nil, nil).Body.String()
	if !strings.Contains(open, `<td class="mono url">deb.debian.org</td>`) {
		t.Error("destination not undecided again after taking the ignore back")
	}
	// Scope "client" creates the host on the fly.
	expectFlash(t, env.post(t, target, url.Values{"choice": {"domain:deb.debian.org"}, "decision": {"ignore"}, "ignore_scope": {"client"}}), "ok=ignored")
	entries, _ = env.store.Q().ListIgnored(ctx)
	if len(entries) != 1 || entries[0].Target.ClientID == 0 {
		t.Fatalf("host scope = %+v", entries)
	}
}

// A blocked line of the live log shows what was decided since instead of
// offering the decision again.
func TestLogShowsDecisions(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	if err := env.store.Q().PutPort(ctx, store.Port{Port: 443, Protocol: rule.ProtocolHTTPS}); err != nil {
		t.Fatal(err)
	}
	target := "/approve/" + strconv.FormatInt(env.entryID, 10)
	expect := func(step, want string) {
		t.Helper()
		page := env.do(t, http.MethodGet, "/log", &env.admin, nil, nil).Body.String()
		for text, state := range map[string]string{`href="` + target: "", ">approved</span>": decisionAllowed, ">ignored</a>": decisionIgnored} {
			if strings.Contains(page, text) != (state == want) {
				t.Errorf("%s: %q shown: %v", step, text, state != want)
			}
		}
	}
	expect("open", "")
	expectFlash(t, env.post(t, target, url.Values{"choice": {"domain:deb.debian.org"}, "decision": {"ignore"}, "ignore_scope": {"all"}}), "ok=ignored")
	expect("ignored", decisionIgnored)
	expectFlash(t, env.post(t, target, url.Values{"choice": {"domain:deb.debian.org"}, "decision": {"client"}, "ttl_client": {"0"}}), "ok=approved")
	expect("approved", decisionAllowed) // it passes, so the ignore entry no longer matters

	// The destination is allowed, yet the client was refused inside the
	// inspected connection: another rule is still needed.
	id, err := env.store.Q().InsertLogEntry(ctx, store.LogEntry{Time: time.Now(), ClientIP: "203.0.113.5", ResultCode: "NONE_NONE",
		HTTPStatus: 400, Method: "CONNECT", URL: "deb.debian.org:443", Host: "deb.debian.org", MIME: "-", Denied: true, ErrCode: "ERR_PROTOCOL_UNKNOWN"})
	if err != nil {
		t.Fatal(err)
	}
	if page := env.do(t, http.MethodGet, "/log", &env.admin, nil, nil).Body.String(); !strings.Contains(page, `href="/approve/`+strconv.FormatInt(id, 10)) {
		t.Error("protocol error without buttons")
	}
}

func TestDismissUntilNextBlock(t *testing.T) {
	env := newTestEnv(t)
	listed := func() bool {
		open := env.do(t, http.MethodGet, "/log/open", &env.admin, nil, nil).Body.String()
		return strings.Contains(open, `<td class="mono url">deb.debian.org</td>`)
	}
	if !listed() {
		t.Fatal("destination not undecided")
	}
	dismiss := "/log/open/" + strconv.FormatInt(env.entryID, 10) + "/dismiss"
	if response := env.do(t, http.MethodPost, dismiss, &env.viewer, url.Values{webui.CSRFField: {env.browsers.Token(env.viewer.Username)}}, nil); response.Code != http.StatusForbidden {
		t.Fatalf("viewer dismissal: %d", response.Code)
	}
	expectFlash(t, env.post(t, dismiss, url.Values{}), "ok=dismissed")
	if listed() {
		t.Error("dismissed destination still undecided")
	}
	if _, err := env.store.Q().InsertLogEntry(context.Background(), store.LogEntry{
		Time: time.Now(), ClientIP: "203.0.113.6", ResultCode: "TCP_DENIED", HTTPStatus: 403,
		Method: "CONNECT", URL: "deb.debian.org:443", Host: "deb.debian.org", MIME: "-", Denied: true,
	}); err != nil {
		t.Fatal(err)
	}
	if !listed() {
		t.Error("destination not undecided again after the next block")
	}
}

func TestSettingsAreSavedToTheFile(t *testing.T) {
	env := newTestEnv(t)
	if response := env.do(t, http.MethodGet, "/settings", &env.viewer, nil, nil); response.Code != http.StatusForbidden {
		t.Fatalf("viewer GET /settings: %d", response.Code)
	}
	for _, tab := range env.product.SettingsTabs {
		if response := env.do(t, http.MethodGet, "/settings?tab="+tab, &env.admin, nil, nil); response.Code != http.StatusOK {
			t.Fatalf("GET /settings?tab=%s: %d %s", tab, response.Code, response.Body.String())
		}
	}
	form := url.Values{
		"count_ignored": {"1"}, "block_spike": {"1"}, "block_spike_factor": {"3,5"}, "block_spike_baseline": {"14"},
		"block_spike_min": {"10"}, "fan_out_destinations": {"30"}, "ip_destinations_min": {"1"}, "unusual_hour_min": {"5"},
		"unusual_hour_baseline": {"30"}, "denied_ports_min": {"1"}, "silent_hosts_days": {"7"}, "certificate_warn_days": {"21"},
	}
	expectFlash(t, env.post(t, "/settings/anomalies", form), "ok=saved")
	values := env.live.Values().Anomalies
	if values.BlockSpike.Factor != 3.5 || values.BlockSpike.BaselineDays != 14 || values.FanOut.Enabled || values.Certificate.WarnDays != 21 {
		t.Fatalf("anomalies = %+v", values)
	}
	content, err := os.ReadFile(env.live.Path())
	if err != nil || !strings.Contains(string(content), "factor: 3.5") || !strings.Contains(string(content), "warn_days: 21") {
		t.Fatalf("settings file:\n%s\n%v", content, err)
	}

	form.Set("block_spike_baseline", "500")
	if response := env.post(t, "/settings/anomalies", form); response.Code != http.StatusBadRequest ||
		!strings.Contains(response.Body.String(), "between 1 and 90") {
		t.Fatalf("invalid value: %d", response.Code)
	}
	if env.live.Values().Anomalies.BlockSpike.BaselineDays != 14 {
		t.Fatal("invalid value was applied")
	}

	general := url.Values{
		"default_language": {"en"}, "timezone": {"UTC"}, "page_size": {"50"},
		"live_rows": {"200"}, "min_password_length": {"12"}, "ttl_choices": {"1h, 8h"}, "default_ttl": {"8h"},
		"max_custom_ttl": {"720h"}, "log_days": {"10"}, "stats_days": {"30"}, "audit_days": {"90"}, "dns_resolver": {"192.0.2.53"},
	}
	for _, tab := range []string{"display", "approvals", "retention"} {
		expectFlash(t, env.post(t, "/settings/"+tab, general), "ok=saved")
	}
	// An address without port gets the DNS port; the PTR worker uses it at once.
	if resolver := env.live.Config().DNS.Resolver; resolver != "192.0.2.53:53" {
		t.Fatalf("dns resolver = %q", resolver)
	}
	if choices := env.live.Config().Rules.TTLChoices; len(choices) != 2 || choices[1] != 8*time.Hour {
		t.Fatalf("ttl choices = %v", choices)
	}
	if retention := env.live.Values().Retention; retention.LogDays != 10 || retention.StatsDays != 30 || retention.AuditDays != 90 {
		t.Fatalf("retention = %+v", retention)
	}

	// A file edited by hand is not overwritten.
	if err := os.WriteFile(env.live.Path(), append(content, []byte("\n# edited\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if response := env.post(t, "/settings/display", general); response.Code != http.StatusBadRequest {
		t.Fatalf("save over a hand edit: %d", response.Code)
	}
}

func TestCertificateTabShowsAllModes(t *testing.T) {
	env := newTestEnv(t)
	page := env.do(t, http.MethodGet, "/settings?tab=tls", &env.admin, nil, nil).Body.String()
	for _, want := range []string{"Manually placed CA", "Intermediate CA from own PKI", "Own root CA of patchGate",
		"No CA found.", `action="/settings/certificate/csr"`, `action="/settings/certificate/ca"`} {
		if !strings.Contains(page, want) {
			t.Errorf("certificate tab misses %q", want)
		}
	}
	if got := strings.Join(env.certCalls, ","); got != "status" {
		t.Errorf("helper calls = %s", got)
	}
	if response := env.post(t, "/settings/certificate/restart", url.Values{}); response.Code != http.StatusNotFound {
		t.Errorf("removed restart action answered %d", response.Code)
	}
	// Without a helper answer the modes can still be selected.
	env.certAnswer = `{"status":{"modes":{}},"error":"helper failed"}`
	page = env.do(t, http.MethodGet, "/settings?tab=tls", &env.admin, nil, nil).Body.String()
	if !strings.Contains(page, `name="mode" value="csr"`) || strings.Contains(page, `action="/settings/certificate/csr"`) {
		t.Error("certificate tab without status does not offer the mode choice only")
	}
}

func TestCertificateActions(t *testing.T) {
	env := newTestEnvWith(t, func(cfg *config.Config) { cfg.TLS.Enabled = true })
	expectFlash(t, env.post(t, "/settings/certificate/csr", url.Values{"common_name": {"bad\nname"}, "key_type": {"ecdsa-p256"}}), "err=invalid_input")
	expectFlash(t, env.post(t, "/settings/certificate/csr", url.Values{"common_name": {"Proxy CA"}, "key_type": {"ecdsa-p256"}}), "ok=certificate_csr")
	ca := url.Values{"common_name": {"Proxy CA"}, "key_type": {"ecdsa-p256"}, "validity_years": {"2"}}
	expectFlash(t, env.post(t, "/settings/certificate/ca", ca), "err=invalid_input")
	expectFlash(t, env.post(t, "/settings/certificate/ca", cloneWith(ca, "validity_years", "1")), "ok=certificate_ca")
	env.certAnswer = `{"status":{"modes":{}},"error":"squid -k parse failed"}`
	expectFlash(t, env.post(t, "/settings/certificate/install", url.Values{"certificate_text": {"-----BEGIN CERTIFICATE-----"}}), "err=certificate")
	if got := strings.Join(env.certCalls, ","); got != "csr,ca,install" {
		t.Fatalf("helper calls = %s", got)
	}
	if env.restarts != 0 {
		t.Errorf("a certificate of a mode that is not selected restarted Squid %d times", env.restarts)
	}
	// Switched on without a usable certificate: the overview names the task.
	if overview := env.do(t, http.MethodGet, "/?view=overview", &env.admin, nil, nil).Body.String(); !strings.Contains(overview, "No usable CA for TLS inspection") {
		t.Error("overview does not warn about the certificate")
	}
}

func TestTLSSwitchNeedsUsableCertificate(t *testing.T) {
	env := newTestEnv(t)
	enable := url.Values{"enabled": {"1"}}
	expectFlash(t, env.post(t, "/settings/certificate/mode", url.Values{"mode": {"other"}}), "err=invalid_input")
	expectFlash(t, env.post(t, "/settings/certificate/mode", url.Values{"mode": {"local_ca"}}), "ok=certificate_mode")
	base := env.restarts // the first synchronisation of a process restarts Squid
	setup := env.do(t, http.MethodGet, "/settings?tab=tls", &env.admin, nil, nil).Body.String()
	for _, want := range []string{`action="/settings/tls/listen"`, `action="/settings/tls/enable"`, `href="#mode-local_ca"`, `id="mode-local_ca"`, `name="mode" value="csr"`} {
		if !strings.Contains(setup, want) {
			t.Errorf("settings tab TLS misses %q", want)
		}
	}
	if !strings.Contains(setup, `<details class="explain" open>`) {
		t.Error("the open setup steps are folded")
	}
	if strings.Contains(setup, `action="/settings/tls/exceptions"`) || !strings.Contains(setup, "Available once a usable CA") {
		t.Error("the exceptions are not locked without a usable CA")
	}

	env.certAnswer = usableCertAnswer(t, config.TLSModeLocalCA)
	expectFlash(t, env.post(t, "/settings/tls/enable", enable), "err=proxy_listen")
	expectFlash(t, env.post(t, "/settings/tls/listen", url.Values{"listen": {"192.0.2.10:3128"}}), "ok=saved")
	env.certAnswer = `{"status":{"modes":{}}}`
	expectFlash(t, env.post(t, "/settings/tls/enable", enable), "err=tls_certificate")
	env.certAnswer = usableCertAnswer(t, config.TLSModeLocalCA)
	expectFlash(t, env.post(t, "/settings/tls/enable", enable), "ok=saved")
	if values := env.live.Values(); !values.TLS.Enabled || values.TLS.Mode != "local_ca" || values.Proxy.Listen != "192.0.2.10:3128" {
		t.Fatalf("settings = %+v %+v", values.TLS, values.Proxy)
	}
	conf := env.conf(t)
	if !strings.Contains(conf, "http_port 192.0.2.10:3128 ssl-bump name=sg_bump tls-cert=/etc/squid/ssl/local_ca/ca.pem tls-key=/etc/squid/ssl/local_ca/ca.key") {
		t.Errorf("ssl-bump port not written:\n%s", conf)
	}
	if env.restarts != base+2 {
		t.Errorf("restarts = %d, want %d for the new port and the switch", env.restarts, base+2)
	}
	setup = env.do(t, http.MethodGet, "/settings?tab=tls", &env.admin, nil, nil).Body.String()
	if !strings.Contains(setup, `<details class="explain">`) || strings.Count(setup, `>Active, valid until `) != 1 {
		t.Error("the settings do not fold the finished steps and mark the CA in use")
	}
	if !strings.Contains(setup, "TLS inspection is in effect.") || !strings.Contains(setup, `action="/settings/tls/exceptions"`) {
		t.Error("the TLS page does not report the effective state and offer the exceptions")
	}

	// A new CA of the selected mode while TLS inspection is in effect needs
	// a restart: the file names stay the same.
	expectFlash(t, env.post(t, "/settings/certificate/ca", url.Values{"common_name": {"Proxy CA"}, "key_type": {"ecdsa-p256"}, "validity_years": {"1"}}), "ok=certificate_ca")
	if env.restarts != base+3 {
		t.Errorf("restarts = %d after a new CA, want %d", env.restarts, base+3)
	}

	// While switched on, the address keeps its IP address.
	expectFlash(t, env.post(t, "/settings/tls/listen", url.Values{"listen": {"3128"}}), "err=proxy_listen")

	// An address that Squid can not open is taken back.
	env.foreign = "203.0.113.9:3128"
	expectFlash(t, env.post(t, "/settings/tls/listen", url.Values{"listen": {env.foreign}}), "err=proxy_listen_unusable")
	if body := env.do(t, http.MethodGet, "/settings?tab=tls", &env.admin, nil, nil).Body.String(); strings.Contains(body, env.foreign) || !strings.Contains(body, "192.0.2.10:3128") {
		t.Fatal("the unusable proxy address was kept")
	}
	env.foreign = ""

	// Switching off writes a plain port and restarts again.
	expectFlash(t, env.post(t, "/settings/tls/enable", url.Values{}), "ok=saved")
	if conf := env.conf(t); strings.Contains(conf, "ssl-bump") || !strings.Contains(conf, "http_port 192.0.2.10:3128\n") {
		t.Errorf("plain port not written:\n%s", conf)
	}
	if env.restarts != base+6 { // two of them for the refused address
		t.Errorf("restarts = %d after switching off, want %d", env.restarts, base+6)
	}
}

func TestModeChangeWhileSwitchedOn(t *testing.T) {
	env := newTestEnvWith(t, func(cfg *config.Config) { cfg.TLS.Enabled = true })
	env.certAnswer = usableCertAnswer(t, config.TLSModeManual)
	expectFlash(t, env.post(t, "/settings/certificate/mode", url.Values{"mode": {"local_ca"}}), "ok=certificate_mode")
	if values := env.live.Values(); !values.TLS.Enabled || values.TLS.Mode != config.TLSModeLocalCA {
		t.Fatalf("settings = %+v", values.TLS)
	}
	if strings.Contains(env.conf(t), "ssl-bump") {
		t.Error("TLS inspection stays in effect without a usable certificate of the new mode")
	}
}

func TestCACertificateDownload(t *testing.T) {
	env := newTestEnv(t)
	if response := env.do(t, http.MethodGet, "/tls/ca.crt?mode=local_ca", &env.viewer, nil, nil); response.Code != http.StatusNotFound {
		t.Fatalf("download without a certificate: %d", response.Code)
	}
	env.certAnswer = usableCertAnswer(t, config.TLSModeLocalCA)
	if _, err := env.certs.Status(context.Background()); err != nil {
		t.Fatal(err)
	}
	der := env.do(t, http.MethodGet, "/tls/ca.crt?mode=local_ca", &env.viewer, nil, nil)
	if der.Code != http.StatusOK || der.Header().Get("Content-Type") != "application/pkix-cert" {
		t.Fatalf("crt download: %d %s", der.Code, der.Header().Get("Content-Type"))
	}
	if cert, err := x509.ParseCertificate(der.Body.Bytes()); err != nil || cert.Subject.CommonName != "Test CA" {
		t.Errorf("crt = %v, %v", cert, err)
	}
	pemResponse := env.do(t, http.MethodGet, "/tls/ca.pem?mode=local_ca", &env.viewer, nil, nil)
	if body := pemResponse.Body.String(); !strings.HasPrefix(body, "-----BEGIN CERTIFICATE-----") || strings.Contains(body, "PRIVATE") {
		t.Errorf("pem download = %q", body)
	}
}

func TestBackupContainsDatabaseAndFiles(t *testing.T) {
	env := newTestEnv(t)
	if response := env.do(t, http.MethodPost, "/settings/backup", &env.viewer,
		url.Values{webui.CSRFField: {env.browsers.Token(env.viewer.Username)}}, nil); response.Code != http.StatusForbidden {
		t.Fatalf("viewer backup: %d", response.Code)
	}
	response := env.post(t, "/settings/backup", url.Values{})
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/gzip" {
		t.Fatalf("backup: %d %s", response.Code, response.Body.String())
	}
	names := readTarGz(t, response.Body.Bytes())
	if strings.Join(names, ",") != "MANIFEST.txt,config.yaml,patchgate.db,settings.yaml" {
		t.Fatalf("archive = %v", names)
	}
	leftovers, err := filepath.Glob(filepath.Join(filepath.Dir(env.store.Path()), ".backup-*"))
	if err != nil || len(leftovers) != 0 {
		t.Fatalf("snapshot not removed: %v %v", leftovers, err)
	}
}

func readTarGz(t *testing.T, data []byte) []string {
	t.Helper()
	zipped, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	archive := tar.NewReader(zipped)
	var names []string
	for {
		header, err := archive.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, header.Name)
	}
	sort.Strings(names)
	return names
}

func TestAnomalyReactions(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	q := env.store.Q()
	clientID, err := q.CreateClient(ctx, "203.0.113.5", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ttl := strconv.FormatInt(int64(config.Defaults().Rules.TTLChoices[0]/time.Second), 10)
	react := func(kind string, extra url.Values) url.Values {
		form := url.Values{"indicator": {anomaly.FanOut}, "address": {"203.0.113.5"}, "kind": {kind}, "return_to": {"/"}}
		maps.Copy(form, extra)
		return form
	}
	expectFlash(t, env.post(t, "/anomalies/reactions", react("ack", url.Values{"note": {"known scanner"}})), "ok=anomaly_ack")
	expectFlash(t, env.post(t, "/anomalies/reactions", react("mute", url.Values{"ttl": {ttl}})), "ok=anomaly_mute")
	expectFlash(t, env.post(t, "/anomalies/reactions", react("exclude", url.Values{"ttl": {"0"}})), "ok=anomaly_exclude")
	// Muting needs an end; indicator, address and kind must be known.
	expectFlash(t, env.post(t, "/anomalies/reactions", react("mute", url.Values{"ttl": {"0"}})), "err=")
	expectFlash(t, env.post(t, "/anomalies/reactions", react("ack", url.Values{"indicator": {"nope"}})), "err=")
	expectFlash(t, env.post(t, "/anomalies/reactions", react("ack", url.Values{"address": {"example.org"}})), "err=")
	expectFlash(t, env.post(t, "/anomalies/reactions", react("forget", nil)), "err=")
	viewer := env.do(t, http.MethodPost, "/anomalies/reactions", &env.viewer,
		cloneWith(react("ack", nil), webui.CSRFField, env.browsers.Token(env.viewer.Username)), nil)
	if viewer.Code != http.StatusForbidden {
		t.Errorf("viewer reaction: %d", viewer.Code)
	}

	reactions, err := q.ListAnomalyReactions(ctx, time.Now())
	if err != nil || len(reactions) != 3 {
		t.Fatalf("reactions = %+v, %v", reactions, err)
	}
	host := env.do(t, http.MethodGet, "/clients/"+strconv.FormatInt(clientID, 10), &env.admin, nil, nil).Body.String()
	if !strings.Contains(host, "known scanner") {
		t.Error("host page misses the reactions")
	}
	settingsPage := env.do(t, http.MethodGet, "/settings?tab=anomalies", &env.admin, nil, nil).Body.String()
	var excluded store.AnomalyReaction
	for _, reaction := range reactions {
		if reaction.Kind == core.ReactionExclude {
			excluded = reaction
		}
	}
	if !strings.Contains(settingsPage, "/anomalies/reactions/"+strconv.FormatInt(excluded.ID, 10)+"/delete") {
		t.Error("settings miss the excluded host")
	}
	expectFlash(t, env.post(t, "/anomalies/reactions/"+strconv.FormatInt(excluded.ID, 10)+"/delete",
		url.Values{"return_to": {"/settings?tab=anomalies"}}), "ok=anomaly_reaction_removed")
	if again := env.post(t, "/anomalies/reactions/"+strconv.FormatInt(excluded.ID, 10)+"/delete", url.Values{}); again.Code != http.StatusNotFound {
		t.Errorf("second withdrawal: %d", again.Code)
	}
	if reactions, _ = q.ListAnomalyReactions(ctx, time.Now()); len(reactions) != 2 {
		t.Errorf("after withdrawal = %+v", reactions)
	}
	audit, err := q.ListAudit(ctx, core.AuditFilter{}, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	actions := map[string]bool{}
	for _, entry := range audit {
		actions[entry.Action] = true
	}
	for _, want := range []string{"anomaly.ack", "anomaly.mute", "anomaly.exclude", "anomaly.reaction.delete"} {
		if !actions[want] {
			t.Errorf("audit misses %s", want)
		}
	}
}

func TestOpenBlocksOfOneHost(t *testing.T) {
	env := newTestEnv(t)
	page := env.do(t, http.MethodGet, "/log/open?client=203.0.113.5", &env.admin, nil, nil).Body.String()
	if !strings.Contains(page, "deb.debian.org") || !strings.Contains(page, "return_to=%2flog%2fopen%3fclient%3d203.0.113.5") {
		t.Error("blocks of the host missing")
	}
	if page = env.do(t, http.MethodGet, "/log/open?client=203.0.113.6", &env.admin, nil, nil).Body.String(); strings.Contains(page, "deb.debian.org") {
		t.Error("blocks of another host listed")
	}
}

// Many hosts and destinations: the list has pages and names only the first
// hosts of a destination, the rest is a number that links to the log.
func TestOpenBlocksPagesAndFewHosts(t *testing.T) {
	env := newTestEnv(t)
	ctx, now := t.Context(), time.Now()
	deny := func(client, host string) {
		if _, err := env.store.Q().InsertLogEntry(ctx, store.LogEntry{Time: now, ClientIP: client, Method: "CONNECT", URL: host + ":443",
			Host: host, HTTPStatus: 403, ResultCode: "TCP_DENIED", Denied: true}); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 5 {
		deny(fmt.Sprintf("203.0.113.%d", 100+i), "many.example.net")
	}
	for i := range 400 {
		deny("203.0.113.5", fmt.Sprintf("d%03d.example.net", i))
	}
	seen := map[string]int{}
	rows := regexp.MustCompile(`<td class="mono url">([^<]+)</td>`)
	next := regexp.MustCompile(`href="(/log/open\?page=\d+)"[^>]*>Next<`)
	pages, few := 0, false
	for path := "/log/open"; path != "" && pages < 100; pages++ {
		body := env.do(t, http.MethodGet, path, &env.admin, nil, nil).Body.String()
		few = few || strings.Contains(body, `href="/log?q=many.example.net&amp;show=denied"`) && strings.Contains(body, ">+2</a>")
		for _, row := range rows.FindAllStringSubmatch(body, -1) {
			seen[row[1]]++
		}
		path = ""
		if match := next.FindStringSubmatch(body); match != nil {
			path = match[1]
		}
	}
	if pages < 2 || len(seen) != 402 {
		t.Errorf("%d destinations on %d pages, want 402 on several", len(seen), pages)
	}
	for host, count := range seen {
		if count != 1 {
			t.Errorf("%s listed %d times", host, count)
		}
	}
	if !few {
		t.Error("the further hosts of a destination are not summed up")
	}
}

func TestNightlyBackupSettingsAndFiles(t *testing.T) {
	env := newTestEnv(t)
	form := url.Values{"enabled": {"1"}, "time": {"03:30"}, "keep": {"0"}}
	if response := env.post(t, "/settings/backup/schedule", form); response.Code != http.StatusBadRequest {
		t.Fatalf("keep 0: %d", response.Code)
	}
	form.Set("keep", "14")
	expectFlash(t, env.post(t, "/settings/backup/schedule", form), "ok=saved")
	if backup := env.live.Values().Backup; !backup.Enabled || backup.Time != "03:30" || backup.Keep != 14 {
		t.Fatalf("stored = %+v", backup)
	}

	page := env.do(t, http.MethodGet, "/settings?tab=backup", &env.admin, nil, nil).Body.String()
	if !strings.Contains(page, "No nightly backup yet") {
		t.Fatal("empty list not shown")
	}
	if err := env.backups.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	files, err := env.backups.List()
	if err != nil || len(files) != 1 {
		t.Fatalf("files = %v, %v", files, err)
	}
	page = env.do(t, http.MethodGet, "/settings?tab=backup", &env.admin, nil, nil).Body.String()
	if !strings.Contains(page, "/settings/backup/files/"+files[0].Name) {
		t.Fatal("backup not listed")
	}
	download := env.do(t, http.MethodGet, "/settings/backup/files/"+files[0].Name, &env.admin, nil, nil)
	if download.Code != http.StatusOK {
		t.Fatalf("download: %d", download.Code)
	}
	if names := readTarGz(t, download.Body.Bytes()); strings.Join(names, ",") != "MANIFEST.txt,config.yaml,patchgate.db,settings.yaml" {
		t.Fatalf("archive = %v", names)
	}
	for target, want := range map[string]int{
		"/settings/backup/files/settings.yaml":                           http.StatusNotFound,
		"/settings/backup/files/patchgate-backup-20260101-000000.tar.gz": http.StatusNotFound,
	} {
		if response := env.do(t, http.MethodGet, target, &env.admin, nil, nil); response.Code != want {
			t.Errorf("%s: %d", target, response.Code)
		}
	}
	if response := env.do(t, http.MethodGet, "/settings/backup/files/"+files[0].Name, &env.viewer, nil, nil); response.Code != http.StatusForbidden {
		t.Fatalf("viewer: %d", response.Code)
	}
}
