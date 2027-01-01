package squidlog

import (
	"strings"
	"testing"
	"time"
)

func TestInspectedAccessDecision(t *testing.T) {
	for _, tc := range []struct {
		line   string
		denied bool
	}{
		{"TCP_DENIED/200 CONNECT updates.example:443 - bump ERR_ACCESS_DENIED", true},
		{"NONE_NONE/403 GET https://updates.example/ text/html - ERR_ACCESS_DENIED", true},
		{"TCP_MISS/403 GET https://updates.example/ text/html bump -", false},
		{"NONE_NONE/200 CONNECT updates.example:443 - bump ERR_SECURE_ACCEPT_FAIL", false},
	} {
		entry, err := Parse("1733312345.001 12 203.0.113.5 " + tc.line + " 45000 - -")
		if err != nil || entry.Denied != tc.denied {
			t.Errorf("%s: denied=%t, err=%v", tc.line, entry.Denied, err)
		}
	}
}

func TestParseConnectDenied(t *testing.T) {
	entry, err := Parse("1733312345.678      0 198.51.100.5 TCP_DENIED/403 CONNECT deb.debian.org:443 -")
	if err != nil {
		t.Fatal(err)
	}
	if !entry.Time.Equal(time.UnixMilli(1733312345678)) {
		t.Errorf("time = %v", entry.Time)
	}
	if entry.ClientIP != "198.51.100.5" || entry.ResultCode != "TCP_DENIED" || entry.HTTPStatus != 403 {
		t.Errorf("unexpected entry %+v", entry)
	}
	if entry.Host != "deb.debian.org" || !entry.Denied || entry.Method != "CONNECT" {
		t.Errorf("unexpected entry %+v", entry)
	}
	if _, ok := ExactURL(entry); ok {
		t.Error("CONNECT has an exact URL")
	}
	if entry.BumpMode != "-" || entry.ErrCode != "-" {
		t.Errorf("short format: bump=%q err=%q", entry.BumpMode, entry.ErrCode)
	}
}

func TestParseHTTP(t *testing.T) {
	entry, err := Parse("1733312345.001    120 2001:db8::5 TCP_MISS/200 GET http://Example.com/pool/a.deb application/octet-stream")
	if err != nil {
		t.Fatal(err)
	}
	if entry.Host != "example.com" || entry.Denied || entry.ElapsedMS != 120 || entry.ClientIP != "2001:db8::5" {
		t.Errorf("unexpected entry %+v", entry)
	}
	if exact, ok := ExactURL(entry); !ok || exact != "http://example.com/pool/a.deb" {
		t.Errorf("exact URL = %q, %v", exact, ok)
	}
}

func TestParseRejectsMalformed(t *testing.T) {
	lines := []string{
		"",
		"garbage",
		"1733312345.678 0 not-an-ip TCP_DENIED/403 CONNECT a.b:443 -",
		"1733312345 0 203.0.113.1 TCP_DENIED/403 CONNECT a.b:443 -",
		"1733312345.678 0 203.0.113.1 TCP_DENIED/40 CONNECT a.b:443 -",
		"1733312345.678 0 203.0.113.1 TCP_DENIED/403 CONNECT a.b:443 - extra",
		"1733312345.678 -1 203.0.113.1 TCP_DENIED/403 CONNECT a.b:443 -",
		"1733312345.678 0 203.0.113.1 tcp_denied/403 CONNECT a.b:443 -",
	}
	for _, line := range lines {
		if _, err := Parse(line); err == nil {
			t.Errorf("accepted %q", line)
		}
	}
}

// TestParseUnusualRequest checks that neither a client nor a server can keep
// a request out of the log.
func TestParseUnusualRequest(t *testing.T) {
	long := "http://example.com/" + strings.Repeat("a", 2*maxURLLength)
	for line, want := range map[string][3]string{
		"X1 http://example.com/ text/html":  {"OTHER", "http://example.com/", "text/html"},
		"get http://example.com/ text/html": {"OTHER", "http://example.com/", "text/html"},
		`GET http://example.com/ "a"`:       {"GET", "http://example.com/", "-"},
		"GET " + long + " -":                {"GET", long[:maxURLLength], "-"},
	} {
		entry, err := Parse("1733312345.678 0 203.0.113.1 TCP_MISS/200 " + line)
		if got := [3]string{entry.Method, entry.URL, entry.MIME}; err != nil || got != want || entry.Host != "example.com" {
			t.Errorf("%.60s: %.80v, host %q, %v", line, got, entry.Host, err)
		}
	}
}

func TestParseHost(t *testing.T) {
	for request, want := range map[string]string{
		"CONNECT [2001:db8::1]:443":   "[2001:db8::1]",
		"GET http://[2001:db8::1]/a":  "[2001:db8::1]",
		"CONNECT 192.0.2.1:443":       "192.0.2.1",
		"CONNECT [fe80::1]:443":       "",
		"CONNECT error_host:443":      "",
		"GET http://[2001:db8::1]x/a": "",
	} {
		entry, err := Parse("1733312345.678 0 203.0.113.1 TCP_DENIED/403 " + request + " -")
		if err != nil {
			t.Fatal(err)
		}
		if entry.Host != want {
			t.Errorf("%s: host = %q, want %q", request, entry.Host, want)
		}
	}
}

// TestParseConnectionFields checks that the fields on source port and
// destination address do not change the entry.
func TestParseConnectionFields(t *testing.T) {
	const line = "1733312345.001 12 203.0.113.5 TCP_TUNNEL/200 CONNECT deb.debian.org:443 - splice -"
	want, err := Parse(line)
	if err != nil {
		t.Fatal(err)
	}
	for _, fields := range []string{" 51022 192.0.2.80 443", " 51022 2001:db8::80 443", " 51022 - -"} {
		if got, err := Parse(line + fields); err != nil || got != want {
			t.Errorf("fields %q: %+v, %v", fields, got, err)
		}
	}
	for _, fields := range []string{" 51022", " 51022 192.0.2.80", " 51022 192.0.2.80 443 extra"} {
		if _, err := Parse(line + fields); err == nil {
			t.Errorf("accepted fields %q", fields)
		}
	}
}

func TestParseTLSFields(t *testing.T) {
	bumped, err := Parse("1733312345.001 12 203.0.113.5 TCP_MISS/200 GET https://github.com/acme/repo/archive/x.zip?y=1 application/zip bump -")
	if err != nil {
		t.Fatal(err)
	}
	if bumped.BumpMode != "bump" || bumped.TLSHandling() != "bump" || bumped.Host != "github.com" || bumped.Denied {
		t.Errorf("bumped entry %+v", bumped)
	}
	if _, ok := ExactURL(bumped); ok {
		t.Error("URL with query string offered as exact URL")
	}
	prefixes := URLPrefixes(bumped)
	want := []string{"https://github.com/", "https://github.com/acme/", "https://github.com/acme/repo/", "https://github.com/acme/repo/archive/"}
	if len(prefixes) != len(want) {
		t.Fatalf("prefixes = %v", prefixes)
	}
	for index := range want {
		if prefixes[index] != want[index] {
			t.Errorf("prefix %d = %q, want %q", index, prefixes[index], want[index])
		}
	}

	spliced, err := Parse("1733312345.001 12 203.0.113.5 TCP_TUNNEL/200 CONNECT bank.example:443 - splice -")
	if err != nil || spliced.TLSHandling() != "splice" || URLPrefixes(spliced) != nil {
		t.Errorf("spliced entry %+v, %v", spliced, err)
	}

	violation, err := Parse("1733312345.001 0 203.0.113.5 NONE_NONE/400 NONE error:invalid-request - bump ERR_PROTOCOL_UNKNOWN")
	if err != nil {
		t.Fatal(err)
	}
	if !violation.Denied || !violation.ProtocolError() {
		t.Errorf("protocol violation not denied: %+v", violation)
	}

	for _, line := range []string{
		"1733312345.001 12 203.0.113.5 TCP_MISS/200 GET http://a.example/ - BUMP -",
		"1733312345.001 12 203.0.113.5 TCP_MISS/200 GET http://a.example/ - bump ERR;X",
		"1733312345.001 12 203.0.113.5 TCP_MISS/200 GET http://a.example/ - bump",
	} {
		if _, err := Parse(line); err == nil {
			t.Errorf("accepted %q", line)
		}
	}
}
