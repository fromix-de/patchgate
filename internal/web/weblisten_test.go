package web

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// fakeListener records the addresses the web interface is moved to.
type fakeListener struct {
	calls []string
	err   error
}

func (f *fakeListener) Rebind(listen string) error {
	f.calls = append(f.calls, listen)
	return f.err
}

func webForm(listen string) url.Values {
	return url.Values{"web_listen": {listen}}
}

func TestWebInterfaceMovesToNewAddress(t *testing.T) {
	env := newTestEnv(t)
	response := env.post(t, "/settings/web", webForm("9443"))
	if location := response.Header().Get("Location"); response.Code != http.StatusSeeOther ||
		location != "https://example.com:9443/settings?tab=web&ok=web_moved" {
		t.Fatalf("response %d %q", response.Code, location)
	}
	if strings.Join(env.listener.calls, ",") != "9443" || env.live.Values().Web.Listen != "9443" {
		t.Fatalf("calls %v, listen %q", env.listener.calls, env.live.Values().Web.Listen)
	}

	env.listener.calls = nil
	expectFlash(t, env.post(t, "/settings/web", webForm("9443")), "ok=saved")
	if len(env.listener.calls) != 0 {
		t.Fatalf("unchanged address rebound: %v", env.listener.calls)
	}
}

func TestWebInterfaceKeepsAddressWhenPortIsBusy(t *testing.T) {
	env := newTestEnv(t)
	env.listener.err = errors.New("address already in use")
	response := env.post(t, "/settings/web", webForm("192.0.2.10:9443"))
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "address already in use") {
		t.Fatalf("response %d", response.Code)
	}
	if env.live.Values().Web.Listen != "8443" {
		t.Fatalf("listen = %q", env.live.Values().Web.Listen)
	}

	env.listener.err = nil
	if response := env.post(t, "/settings/web", webForm("99999")); response.Code != http.StatusBadRequest ||
		len(env.listener.calls) != 1 {
		t.Fatalf("invalid port: %d, calls %v", response.Code, env.listener.calls)
	}
}

func TestWebInterfaceLocalOnlyFromRemote(t *testing.T) {
	env := newTestEnv(t)
	response := env.post(t, "/settings/web", webForm("127.0.0.1:8443"))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "https://127.0.0.1:8443") {
		t.Fatalf("response %d", response.Code)
	}
	if env.live.Values().Web.Listen != "127.0.0.1:8443" {
		t.Fatalf("listen = %q", env.live.Values().Web.Listen)
	}
}

func TestWebInterfaceOrigin(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "https://proxy.example.lan:8443/settings/general", nil)
	request.RemoteAddr = "127.0.0.1:40000"
	cases := []struct {
		listen    string
		tls       bool
		origin    string
		reachable bool
	}{
		{"9443", true, "https://proxy.example.lan:9443", true},
		{"0.0.0.0:9443", true, "https://proxy.example.lan:9443", true},
		{"192.0.2.10:8443", true, "https://192.0.2.10:8443", true},
		{"127.0.0.1:8080", false, "http://127.0.0.1:8080", true},
		{"[::1]:8443", true, "https://[::1]:8443", true},
	}
	for _, c := range cases {
		origin, reachable := webInterfaceOrigin(request, c.listen, c.tls)
		if origin != c.origin || reachable != c.reachable {
			t.Errorf("%s: %q %v", c.listen, origin, reachable)
		}
	}
}

func TestWebCertificateCSR(t *testing.T) {
	env := newTestEnv(t)
	page := env.do(t, http.MethodGet, "/settings?tab=web", &env.admin, nil, nil).Body.String()
	if !strings.Contains(page, "/settings/web/certificate/csr") || !strings.Contains(page, `name="web_listen"`) {
		t.Fatal("web tab lacks the CSR form or the listen address")
	}

	form := url.Values{"common_name": {"proxy.example.lan"}, "key_type": {"ecdsa-p256"}, "names": {"bad name!"}}
	if response := env.post(t, "/settings/web/certificate/csr", form); response.Code != http.StatusBadRequest {
		t.Fatalf("invalid name: %d", response.Code)
	}
	form.Set("names", "proxy.example.lan, 192.0.2.10")
	expectFlash(t, env.post(t, "/settings/web/certificate/csr", form), "ok=webcert_csr")
	download := env.do(t, http.MethodGet, "/settings/web/certificate/csr", &env.admin, nil, nil)
	if download.Code != http.StatusOK || !strings.Contains(download.Body.String(), "BEGIN CERTIFICATE REQUEST") {
		t.Fatalf("download: %d", download.Code)
	}
	if response := env.post(t, "/settings/web/certificate/install", url.Values{"certificate_text": {"no pem"}}); response.Code != http.StatusBadRequest {
		t.Fatalf("invalid upload: %d", response.Code)
	}
	expectFlash(t, env.post(t, "/settings/web/certificate/discard", url.Values{}), "ok=webcert_discard")
	if download := env.do(t, http.MethodGet, "/settings/web/certificate/csr", &env.admin, nil, nil); download.Code != http.StatusNotFound {
		t.Fatalf("download after discard: %d", download.Code)
	}
	reload := env.post(t, "/settings/web/certificate/reload", url.Values{})
	expectFlash(t, reload, "ok=webcert_reload")
	if reload.Header().Get("Connection") != "close" {
		t.Error("reload keeps the connection with the previous certificate open")
	}
	if response := env.do(t, http.MethodPost, "/settings/web/certificate/csr", &env.viewer, form, nil); response.Code != http.StatusForbidden {
		t.Fatalf("viewer: %d", response.Code)
	}
}
