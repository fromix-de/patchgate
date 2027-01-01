package web

import (
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	libstore "github.com/fromix-de/libgate/store"

	"github.com/fromix-de/patchgate/internal/store"
)

func TestExplainResult(t *testing.T) {
	env := newTestEnv(t)
	tr := env.server.Renderer.Translator(httptest.NewRequest(http.MethodGet, "/", nil))
	for code, key := range map[string]string{
		"TCP_DENIED": "result.denied", "TCP_TUNNEL": "result.tunnel", "TCP_MEM_HIT": "result.hit", "NONE_NONE": "result.none",
	} {
		if got := explainCode(tr, code); got != tr.T(key) {
			t.Errorf("%s: %q", code, got)
		}
	}
	if got := explainCode(tr, "TCP_MISS_ABORTED"); got != tr.T("result.miss")+" "+tr.T("result.aborted") {
		t.Errorf("suffix: %q", got)
	}
	if got := explainCode(tr, "TCP_SWAPFAIL_MISS"); got != "" {
		t.Errorf("unknown code explained: %q", got)
	}
	for key, entry := range map[string]store.LogEntry{
		"result.denied":      {ResultCode: "NONE_NONE", HTTPStatus: 403, Method: "GET", Denied: true},
		"result.denied_page": {ResultCode: "NONE_NONE", HTTPStatus: 403, Method: "GET", Denied: true, URL: "https://a.example/", ErrCode: "ERR_ACCESS_DENIED"},
		"result.tls_step":    {ResultCode: "NONE_NONE", HTTPStatus: 200, Method: "CONNECT", BumpMode: "bump"},
		"result.tls_failed":  {ResultCode: "NONE_NONE", HTTPStatus: 200, Method: "CONNECT", BumpMode: "bump", ErrCode: "ERR_SECURE_ACCEPT_FAIL"},
		"result.no_request":  {ResultCode: "NONE_NONE", Method: "-", URL: "error:transaction-end-before-headers"},
		"result.none":        {ResultCode: "NONE_NONE", HTTPStatus: 503, Method: "GET"},
	} {
		if got := explainEntry(tr, entry); got != tr.T(key) {
			t.Errorf("%s: %q", key, got)
		}
	}
	lines := explainCounts(tr, []libstore.StatsCount{{Key: "TCP_DENIED"}, {Key: "TCP_ODD"}, {Key: "TCP_MISS"}}, explainCode)
	if parts := strings.Split(lines, "\n"); len(parts) != 2 || !strings.HasPrefix(parts[1], "TCP_MISS: ") {
		t.Errorf("lines %q", lines)
	}
}

func TestResultExplainedOnPages(t *testing.T) {
	env := newTestEnv(t)
	if _, err := env.store.Q().InsertLogEntry(t.Context(), store.LogEntry{Time: time.Now(), ClientIP: "203.0.113.5",
		ResultCode: "TCP_TUNNEL", HTTPStatus: 200, Method: "CONNECT", URL: "a.example:443", Host: "a.example"}); err != nil {
		t.Fatal(err)
	}
	body := env.do(t, http.MethodGet, "/log?show=all", &env.admin, nil, nil).Body.String()
	if !strings.Contains(body, `class="explained" data-explain title="`) || !strings.Contains(body, "TCP_TUNNEL/200") {
		t.Error("log does not explain the result")
	}
}

// TestOlderEntriesKeepTheFilter follows the link to the next page.
func TestOlderEntriesKeepTheFilter(t *testing.T) {
	env := newTestEnv(t)
	for i := range env.live.Config().UI.PageSize + 1 {
		if _, err := env.store.Q().InsertLogEntry(t.Context(), store.LogEntry{Time: time.Now(), ClientIP: "203.0.113.5", ResultCode: "TCP_TUNNEL",
			HTTPStatus: 200, Method: "CONNECT", URL: fmt.Sprintf("a%d.example:443", i), Host: fmt.Sprintf("a%d.example", i)}); err != nil {
			t.Fatal(err)
		}
	}
	body := env.do(t, http.MethodGet, "/log?show=all&client=203.0.113.5", &env.admin, nil, nil).Body.String()
	link := regexp.MustCompile(`<a href="(/log\?[^"]*before=[^"]*)"`).FindStringSubmatch(body)
	if link == nil {
		t.Fatal("no link to older entries")
	}
	next := html.UnescapeString(link[1])
	target, err := url.Parse(next)
	if err != nil || target.Query().Get("client") != "203.0.113.5" || target.Query().Get("show") != "all" {
		t.Errorf("link without the filter: %s, %v", next, err)
	}
	if body = env.do(t, http.MethodGet, next, &env.admin, nil, nil).Body.String(); !strings.Contains(body, "a0.example") || strings.Contains(body, "a1.example") {
		t.Error("second page")
	}
}
