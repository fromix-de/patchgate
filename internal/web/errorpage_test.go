package web

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestErrorPageSettings(t *testing.T) {
	env := newTestEnv(t)
	form := url.Values{"errorpage_organization": {" Amt für Beispiele "}, "errorpage_contact": {"IT-Betrieb, 030 1"},
		"errorpage_note": {"Freigabe:\r\nTicket"}, "errorpage_language": {"en"}}
	expectFlash(t, env.post(t, "/settings/errorpage", form), "ok=saved")
	page, err := os.ReadFile(filepath.FromSlash(env.layout.WhitelistDir + "/ERR_ACCESS_DENIED"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Access not approved", "Amt für Beispiele", "IT-Betrieb, 030 1", "Freigabe:\nTicket", `lang="en"`} {
		if !strings.Contains(string(page), want) {
			t.Errorf("%q is missing:\n%s", want, page)
		}
	}
	if tab := env.do(t, http.MethodGet, "/settings?tab=errorpage", &env.admin, nil, nil).Body.String(); !strings.Contains(tab, `value="Amt für Beispiele"`) || !strings.Contains(tab, `value="en" selected`) {
		t.Errorf("values not shown:\n%s", tab)
	}
	form.Set("errorpage_language", "xx")
	if response := env.post(t, "/settings/errorpage", form); response.Code != http.StatusBadRequest {
		t.Errorf("unknown language: %d", response.Code)
	}
	form = url.Values{"errorpage_contact": {strings.Repeat("a", 201)}}
	if response := env.post(t, "/settings/errorpage", form); response.Code != http.StatusBadRequest || env.live.Values().Proxy.ErrorPage.Language != "en" {
		t.Errorf("long contact: %d", response.Code)
	}
}
