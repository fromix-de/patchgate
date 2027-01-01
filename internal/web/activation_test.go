package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/fromix-de/libgate/webui/webuitest"
)

// TestSettingsFormsTakeEffect saves each settings form in the draft,
// activates it and reads the page again.
func TestSettingsFormsTakeEffect(t *testing.T) {
	env := newTestEnv(t)
	site := webuitest.Site{Password: testPassword,
		Get: func(path string) *httptest.ResponseRecorder {
			return env.do(t, http.MethodGet, path, &env.admin, nil, nil)
		},
		Post: func(path string, form url.Values) *httptest.ResponseRecorder { return env.post(t, path, form) }}
	site.Applied(t, []webuitest.Change{
		{Page: "/settings?tab=display", Action: "/settings/display", Set: map[string]string{"product_footer": "Fußzeile", "page_size": "55"}},
		{Page: "/settings?tab=approvals", Action: "/settings/approvals", Set: map[string]string{"auto_create": "1"}},
		{Page: "/settings?tab=retention", Action: "/settings/retention", Set: map[string]string{"log_days": "11"}},
		{Page: "/settings?tab=anomalies", Action: "/settings/anomalies", Set: map[string]string{"block_spike": "-", "fan_out": "1", "fan_out_destinations": "77", "silent_hosts_days": "12"}},
		{Page: "/settings?tab=parent", Action: "/settings/parent", Set: map[string]string{"parent_address": "192.0.2.80", "parent_port": "3128", "parent_username": "gate", "parent_password": "geheim123", "parent_direct": "wsus.example.org"}},
		{Page: "/settings?tab=errorpage", Action: "/settings/errorpage", Set: map[string]string{"errorpage_organization": "Amt", "errorpage_contact": "Tel. 1", "errorpage_note": "Ticket", "errorpage_language": "en"}},
		{Page: "/settings?tab=notifications", Action: "/settings/notifications", Set: map[string]string{"enabled": "1", "recipients": "admin@example.org", "sender": "gate@example.org", "time": "05:15"}},
		{Page: "/documentation", Action: "/settings/documentation", Set: map[string]string{"operator": "Amt"}},
		{Page: "/settings?tab=backup", Action: "/settings/backup/schedule", Set: map[string]string{"enabled": "1", "keep": "9"}},
	})

	listen := webuitest.Change{Page: "/settings?tab=tls", Action: "/settings/tls/listen", Set: map[string]string{"listen": "192.0.2.10:3128"}}
	site.Applied(t, []webuitest.Change{listen})
	site.Draft(t, webuitest.Change{Page: "/settings?tab=web", Action: "/settings/web", Set: map[string]string{"web_listen": "127.0.0.1:9443"}})
	if page := site.Activate(t); env.live.Values().Web.Listen != "127.0.0.1:9443" {
		t.Errorf("web interface not moved: %s", page)
	}
}
