package web

import (
	"strings"

	"github.com/fromix-de/libgate/i18n"
	"github.com/fromix-de/libgate/store"
	"github.com/fromix-de/libgate/webui"

	pgstore "github.com/fromix-de/patchgate/internal/store"
)

// resultKeys are the explanations of the result codes of Squid, see
// https://wiki.squid-cache.org/SquidFaq/SquidLogs. A code that is missing
// here stays without an explanation.
var resultKeys = map[string]string{
	"TCP_DENIED":             "result.denied",
	"TCP_DENIED_REPLY":       "result.denied_reply",
	"TCP_TUNNEL":             "result.tunnel",
	"TCP_MISS":               "result.miss",
	"TCP_HIT":                "result.hit",
	"TCP_MEM_HIT":            "result.hit",
	"TCP_IMS_HIT":            "result.hit",
	"TCP_INM_HIT":            "result.hit",
	"TCP_REFRESH_UNMODIFIED": "result.refresh_unmodified",
	"TCP_REFRESH_MODIFIED":   "result.refresh_modified",
	"NONE":                   "result.none",
	"NONE_NONE":              "result.none",
}

// resultSuffixes are added to a code when the delivery failed.
var resultSuffixes = []struct{ suffix, key string }{
	{"_ABORTED", "result.aborted"},
	{"_TIMEDOUT", "result.timeout"},
	{"_TIMEOUT", "result.timeout"},
}

// noMethod is what Squid logs without a recognised request.
const noMethod = "-"

// explainCode explains a result code by itself, "" if it is unknown.
func explainCode(t i18n.Translator, code string) string {
	suffix := ""
	for _, s := range resultSuffixes {
		if base, ok := strings.CutSuffix(code, s.suffix); ok {
			code, suffix = base, " "+t.T(s.key)
			break
		}
	}
	key, ok := resultKeys[code]
	if !ok {
		return ""
	}
	return t.T(key) + suffix
}

// explainEntry explains the result of one request. NONE_NONE has several
// meanings; the other fields of the entry tell which one applies.
func explainEntry(t i18n.Translator, e pgstore.LogEntry) string {
	none := strings.HasPrefix(e.ResultCode, "NONE")
	switch {
	case e.ErrCode == "ERR_SECURE_ACCEPT_FAIL":
		return t.T("result.tls_failed")
	case e.WithoutRequest():
		return t.T("result.no_request")
	case e.ProtocolError():
		return t.T("result.protocol")
	case e.DeniedFollowUp():
		return t.T("result.denied_page")
	case none && e.Denied:
		return t.T("result.denied")
	case e.TLSStepRecord():
		return t.T("result.tls_step")
	}
	return explainCode(t, e.ResultCode)
}

// explainCounts explains the codes a share bar names, one line each.
func explainCounts(t i18n.Translator, counts []store.StatsCount, explain func(i18n.Translator, string) string) string {
	var lines []string
	for _, count := range counts[:min(len(counts), webui.ShareParts)] {
		if text := explain(t, count.Key); text != "" {
			lines = append(lines, count.Key+": "+text)
		}
	}
	return strings.Join(lines, "\n")
}

// explainMethod explains the missing method; the others are standard.
func explainMethod(t i18n.Translator, method string) string {
	if method == noMethod {
		return t.T("result.no_method")
	}
	return ""
}
