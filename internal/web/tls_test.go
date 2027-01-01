package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/store"
)

func (e *testEnv) post(t *testing.T, target string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	form = cloneWith(form, webui.CSRFField, e.browsers.Token(e.admin.Username))
	return e.do(t, http.MethodPost, target, &e.admin, form, nil)
}

func (e *testEnv) conf(t *testing.T) string {
	t.Helper()
	conf, err := os.ReadFile(filepath.FromSlash(e.layout.ConfFile))
	if err != nil {
		t.Fatal(err)
	}
	return string(conf)
}

func expectFlash(t *testing.T, response *httptest.ResponseRecorder, want string) {
	t.Helper()
	if location := response.Header().Get("Location"); response.Code != http.StatusSeeOther || !strings.Contains(location, want) {
		t.Fatalf("response %d %q, want %q", response.Code, location, want)
	}
}

func TestPortTableAndExceptions(t *testing.T) {
	env := newTestEnv(t)
	const ports, exceptions = "/settings/ports", "/settings/tls/exceptions"
	page := func(tab string) string {
		t.Helper()
		response := env.do(t, http.MethodGet, "/settings?tab="+tab, &env.admin, nil, nil)
		if response.Code != http.StatusOK {
			t.Fatalf("GET tab %s: %d", tab, response.Code)
		}
		return response.Body.String()
	}
	for _, path := range []string{ports, exceptions} {
		form := url.Values{"port": {"990"}, "protocol": {"tunnel"}, webui.CSRFField: {env.browsers.Token(env.viewer.Username)}}
		if response := env.do(t, http.MethodPost, path, &env.viewer, form, nil); response.Code != http.StatusForbidden {
			t.Fatalf("viewer may post to %s: %d", path, response.Code)
		}
	}
	expectFlash(t, env.post(t, ports, url.Values{"port": {"990"}, "protocol": {"tunnel"}, "note": {"FTPS"}}), "ok=saved")
	// Adding a port again does not replace its protocol and note.
	for _, draft := range []string{"", "1"} {
		expectFlash(t, env.post(t, ports, url.Values{"_draft": {draft}, "_key": {"new"}, "port": {"990"}, "protocol": {"http"}}), "err=exists")
	}

	// The page saves in the draft; nothing changes before the activation.
	expectFlash(t, env.post(t, ports, url.Values{"_draft": {"1"}, "_key": {"port 443"}, "change": {"1"}, "port": {"443"}, "protocol": {"https"}}), "ok=drafted")
	expectFlash(t, env.post(t, ports, url.Values{"_draft": {"1"}, "_key": {"port 990"}, "old_port": {"990"}, "kind": {"remove"}}), "ok=drafted")
	expectFlash(t, env.post(t, ports, url.Values{"_draft": {"1"}, "_key": {"port 0"}, "port": {"0"}, "protocol": {"http"}}), "err=port_range")
	expectFlash(t, env.post(t, exceptions, url.Values{"_draft": {"1"}, "_key": {"new"}, "type": {"wildcard"}, "value": {".Bank.example"}}), "ok=drafted")
	expectFlash(t, env.post(t, exceptions, url.Values{"_draft": {"1"}, "_key": {"x"}, "type": {"domain"}, "value": {"no host"}}), "err=")
	if conf := env.conf(t); !strings.Contains(conf, "acl sg_ports_connect port 990\n") {
		t.Fatalf("the draft is in effect before the activation:\n%s", conf)
	}
	html := page("ports")
	for _, want := range []string{"ports in this table", "Tunnel ports apply to all hosts", `action="/settings/ports"`, `class="row removed"`} {
		if !strings.Contains(html, want) {
			t.Errorf("port table misses %s", want)
		}
	}
	if response := env.post(t, "/settings/activate", url.Values{}); response.Code != http.StatusOK {
		t.Fatalf("activation: %d %s", response.Code, response.Header().Get("Location"))
	}
	if conf := env.conf(t); !strings.Contains(conf, "acl sg_ports_connect port 443\n") {
		t.Fatalf("port table not rendered:\n%s", conf)
	}

	for _, bad := range []url.Values{
		{"port": {"0"}, "protocol": {"http"}}, {"port": {"80"}, "protocol": {"gopher"}}, {"port": {"08"}, "protocol": {"http"}},
	} {
		want := "err=port_range"
		if bad.Get("port") == "80" {
			want = "err=invalid_port"
		}
		expectFlash(t, env.post(t, ports, bad), want)
	}
	gone := url.Values{"old_type": {"wildcard"}, "old_value": {".bank.example"}, "kind": {"remove"}}
	bank := url.Values{"type": {"wildcard"}, "value": {".bank.example"}}
	expectFlash(t, env.post(t, exceptions, bank), "err=")
	expectFlash(t, env.post(t, exceptions, url.Values{"type": {"url"}, "value": {"https://a.example/"}}), "err=invalid_input")
	list, err := env.store.Q().ListTLSExceptions(context.Background())
	if err != nil || len(list) != 1 || list[0].Value != ".bank.example" {
		t.Fatalf("exceptions = %+v, %v", list, err)
	}
	if !strings.Contains(page("tls"), "Never decrypt") {
		t.Error("the exceptions are not on the TLS page")
	}
	expectFlash(t, env.post(t, exceptions, gone), "ok=saved")
	if response := env.post(t, exceptions, gone); response.Code != http.StatusNotFound {
		t.Errorf("removing an unknown exception: %d", response.Code)
	}
}

func TestTLSSwitchesAndOverrides(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	clientID, err := env.store.Q().CreateClient(ctx, "203.0.113.9", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	base := "/clients/" + strconv.FormatInt(clientID, 10)
	expectFlash(t, env.post(t, base+"/tls", url.Values{"mode": {"bump"}}), "ok=saved")
	if client, err := env.store.Q().ClientByID(ctx, clientID); err != nil || client.TLSMode != store.TLSBump {
		t.Fatalf("tls mode not stored: %+v, %v", client, err)
	}
	page := env.do(t, http.MethodGet, base+"?tab=settings", &env.admin, nil, nil).Body.String()
	if !strings.Contains(page, `name="mode" value="bump" checked`) || !strings.Contains(page, "TLS inspection is not in effect") {
		t.Error("client page does not show the mode and the disabled hint")
	}
	expectFlash(t, env.post(t, base+"/tls", url.Values{"mode": {"splice"}}), "ok=saved")
	if client, _ := env.store.Q().ClientByID(ctx, clientID); client.TLSMode != store.TLSSplice {
		t.Fatal("tls mode not changed")
	}
	expectFlash(t, env.post(t, base+"/tls", url.Values{"mode": {"maybe"}}), "err=invalid_input")
	expectFlash(t, env.post(t, base+"/tls", url.Values{"mode": {"inherit"}, "return_to": {base + "?tab=settings"}}), "ok=saved")

	form := url.Values{"target_type": {"client"}, "target_id": {strconv.FormatInt(clientID, 10)}, "ttl": {"0"}}
	expectFlash(t, env.post(t, "/rules", cloneWith(cloneWith(cloneWith(cloneWith(form,
		"kind", "domain"), "value", "ftps.example.org"), "port", "990"), "protocol", "tunnel")), "ok=rule_added")
	expectFlash(t, env.post(t, "/rules", cloneWith(cloneWith(cloneWith(cloneWith(form,
		"kind", "url"), "value", "https://a.example/x"), "port", "443"), "protocol", "https")), "err=invalid_port")
	expectFlash(t, env.post(t, "/rules", cloneWith(cloneWith(cloneWith(form,
		"kind", "domain"), "value", "a.example"), "port", "443")), "err=invalid_port")
	expectFlash(t, env.post(t, "/rules", cloneWith(cloneWith(form, "kind", "prefix"), "value", "https://GitHub.com/acme/")), "ok=rule_added_needs_tls")
	expectFlash(t, env.post(t, "/rules", cloneWith(cloneWith(cloneWith(cloneWith(form,
		"kind", "wildcard"), "value", ".ssh.example"), "port", "22"), "protocol", "tunnel")), "ok=rule_added_tunnel_wildcard")

	rules, err := env.store.Q().ListRules(ctx, store.RuleFilter{ClientID: clientID}, time.Now())
	if err != nil || len(rules) != 3 {
		t.Fatalf("rules = %+v, %v", rules, err)
	}
	for _, stored := range rules {
		switch stored.Kind {
		case rule.Domain:
			if stored.Override != (rule.Override{Port: 990, Protocol: rule.ProtocolTunnel}) {
				t.Errorf("override = %+v", stored.Override)
			}
		case rule.Prefix:
			if stored.Value != "https://github.com/acme/" {
				t.Errorf("prefix = %q", stored.Value)
			}
		}
	}
	conf := env.conf(t)
	acl := "sg_client_" + strconv.FormatInt(clientID, 10)
	if !strings.Contains(conf, "http_access allow sg_connect "+acl+" "+acl+"_port_990_tunnel sg_port_990\n") {
		t.Errorf("override not rendered:\n%s", conf)
	}
	if strings.Contains(conf, "ssl_bump") {
		t.Error("ssl_bump rendered although TLS inspection is disabled")
	}
	if page := env.do(t, http.MethodGet, base, &env.admin, nil, nil).Body.String(); !strings.Contains(page, ":990 tunnel") {
		t.Error("override not shown on client page")
	}
}

func TestApproveConnectOutsidePortTable(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	id, err := env.store.Q().InsertLogEntry(ctx, store.LogEntry{
		Time: time.Now(), ClientIP: "203.0.113.7", ResultCode: "TCP_DENIED", HTTPStatus: 200, Method: "CONNECT",
		URL: "192.0.2.10:22", Host: "192.0.2.10", MIME: "-", Denied: true, ErrCode: "ERR_ACCESS_DENIED",
	})
	if err != nil {
		t.Fatal(err)
	}
	target := "/approve/" + strconv.FormatInt(id, 10)
	page := env.do(t, http.MethodGet, target, &env.admin, nil, nil).Body.String()
	if !strings.Contains(page, "Port 22 is not in the port table") || !strings.Contains(page, `name="decision" value="client" checked`) {
		t.Fatalf("approval form does not offer a rule with its own port:\n%s", page)
	}
	form := url.Values{"choice": {"domain:192.0.2.10"}, "decision": {"client"}, "ttl_client": {"0"}}
	expectFlash(t, env.post(t, target, cloneWith(form, "protocol", "http")), "err=invalid_input")
	expectFlash(t, env.post(t, target, cloneWith(form, "protocol", "tunnel")), "ok=approved")
	client, err := env.store.Q().ClientByAddress(ctx, "203.0.113.7")
	if err != nil {
		t.Fatal(err)
	}
	rules, err := env.store.Q().ListRules(ctx, store.RuleFilter{ClientID: client.ID}, time.Now())
	if err != nil || len(rules) != 1 || rules[0].Override != (rule.Override{Port: 22, Protocol: rule.ProtocolTunnel}) {
		t.Fatalf("rules = %+v, %v", rules, err)
	}
}

func TestApprovePrefixOfDecryptedRequest(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	id, err := env.store.Q().InsertLogEntry(ctx, store.LogEntry{
		Time: time.Now(), ClientIP: "203.0.113.5", ResultCode: "TCP_DENIED", HTTPStatus: 403, Method: "GET",
		URL: "https://github.com/acme/repo/archive/main.zip?x=1", Host: "github.com", MIME: "-", Denied: true,
		BumpMode: "bump", ErrCode: "ERR_ACCESS_DENIED",
	})
	if err != nil {
		t.Fatal(err)
	}
	target := "/approve/" + strconv.FormatInt(id, 10)
	page := env.do(t, http.MethodGet, target, &env.admin, nil, nil).Body.String()
	if !strings.Contains(page, `value="prefix:https://github.com/acme/repo/"`) || strings.Contains(page, `value="url:`) {
		t.Fatalf("approval form lacks prefix choices or offers a URL with query:\n%s", page)
	}
	for _, choice := range []string{"prefix:https://github.com/other/", "prefix:https://evil.example/", "url:https://github.com/acme/repo/archive/main.zip"} {
		expectFlash(t, env.post(t, target, url.Values{"choice": {choice}, "ttl": {"0"}}), "err=")
	}
	expectFlash(t, env.post(t, target, url.Values{"choice": {"prefix:https://github.com/acme/"}, "decision": {"client"}, "ttl_client": {"0"}}), "ok=approved")
	urls, err := os.ReadFile(filepath.FromSlash(path.Join(env.layout.WhitelistDir, "client_1_urls.txt")))
	if err != nil || string(urls) != `^https://github\.com/acme/`+"\n" {
		t.Fatalf("urls file = %q, %v", urls, err)
	}
	log := env.do(t, http.MethodGet, "/log?show=all", &env.admin, nil, nil).Body.String()
	if !strings.Contains(log, "TLS inspected") {
		t.Error("log does not mark the decrypted request")
	}
	for _, want := range []string{`<tr class="minute" data-minute="`, `class="denied" data-minute="`, "data-live-pause", "All hosts",
		`name="show" value="all" checked`, "data-autosubmit", ">blocked<"} {
		if !strings.Contains(log, want) {
			t.Errorf("log page misses %q", want)
		}
	}
}

func TestDestinationAlwaysInspected(t *testing.T) {
	env := newTLSTestEnv(t)
	ctx := context.Background()
	now := time.Now()
	clientID, err := env.store.Q().CreateClient(ctx, "203.0.113.9", "", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := env.store.Q().PutPort(ctx, store.Port{Port: 443, Protocol: rule.ProtocolHTTPS}); err != nil {
		t.Fatal(err)
	}
	presetID, err := env.store.Q().CreatePreset(ctx, "Inspect", "", now)
	if err != nil {
		t.Fatal(err)
	}
	presetPath := "/presets/" + strconv.FormatInt(presetID, 10)
	expectFlash(t, env.post(t, presetPath+"/tls", url.Values{"mode": {"bump"}}), "ok=saved")
	if preset, err := env.store.Q().PresetByID(ctx, presetID); err != nil || !preset.ForceBump || preset.NoBump {
		t.Fatalf("preset mode not stored: %+v, %v", preset, err)
	}
	if page := env.do(t, http.MethodGet, presetPath, &env.admin, nil, nil).Body.String(); !strings.Contains(page, `name="mode" value="bump" checked`) {
		t.Error("preset page does not show the mode")
	}
	expectFlash(t, env.post(t, presetPath+"/tls", url.Values{"mode": {"maybe"}}), "err=invalid_input")

	form := url.Values{"target_type": {"client"}, "target_id": {strconv.FormatInt(clientID, 10)}, "ttl": {"0"}, "tls_bump": {"1"}}
	expectFlash(t, env.post(t, "/rules", cloneWith(cloneWith(form, "kind", "domain"), "value", "secure.example")), "ok=rule_added")
	expectFlash(t, env.post(t, "/rules", cloneWith(cloneWith(form, "kind", "url"), "value", "https://a.example/x")), "err=invalid_tls_bump")
	expectFlash(t, env.post(t, "/rules", cloneWith(cloneWith(cloneWith(cloneWith(form,
		"kind", "domain"), "value", "ssh.example"), "port", "2222"), "protocol", "tunnel")), "err=invalid_tls_bump")

	rules, err := env.store.Q().ListRules(ctx, store.RuleFilter{ClientID: clientID}, now)
	if err != nil || len(rules) != 1 || !rules[0].TLSBump {
		t.Fatalf("rules = %+v, %v", rules, err)
	}
	acl := "sg_client_" + strconv.FormatInt(clientID, 10)
	if conf := env.conf(t); !strings.Contains(conf, "ssl_bump stare sg_tls_step2 "+acl+" "+acl+"_tlsbump ") {
		t.Errorf("destination bump not rendered:\n%s", conf)
	}
	page := env.do(t, http.MethodGet, "/clients/"+strconv.FormatInt(clientID, 10)+"?check=secure.example", &env.admin, nil, nil).Body.String()
	if !strings.Contains(page, "TLS always") || !strings.Contains(page, "set to “always inspect”") {
		t.Errorf("client page lacks the badge or the check reason")
	}
}
