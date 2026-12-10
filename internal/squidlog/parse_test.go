package squidlog

import (
	"testing"
	"time"
)

func TestParseConnectDenied(t *testing.T) {
	entry, err := Parse("1733312345.678      0 192.168.10.5 TCP_DENIED/403 CONNECT deb.debian.org:443 -")
	if err != nil {
		t.Fatal(err)
	}
	if !entry.Time.Equal(time.UnixMilli(1733312345678)) {
		t.Errorf("time = %v", entry.Time)
	}
	if entry.ClientIP != "192.168.10.5" || entry.ResultCode != "TCP_DENIED" || entry.HTTPStatus != 403 {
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
		"1733312345 0 10.0.0.1 TCP_DENIED/403 CONNECT a.b:443 -",
		"1733312345.678 0 10.0.0.1 TCP_DENIED/40 CONNECT a.b:443 -",
		"1733312345.678 0 10.0.0.1 TCP_DENIED/403 CONNECT a.b:443 - extra",
		"1733312345.678 -1 10.0.0.1 TCP_DENIED/403 CONNECT a.b:443 -",
		"1733312345.678 0 10.0.0.1 tcp_denied/403 CONNECT a.b:443 -",
	}
	for _, line := range lines {
		if _, err := Parse(line); err == nil {
			t.Errorf("accepted %q", line)
		}
	}
}

func TestParseInvalidHostIsEmpty(t *testing.T) {
	entry, err := Parse("1733312345.678 0 10.0.0.1 TCP_DENIED/403 CONNECT [2001:db8::1]:443 -")
	if err != nil {
		t.Fatal(err)
	}
	if entry.Host != "" {
		t.Errorf("host = %q, want empty", entry.Host)
	}
}

func TestParseTLSFields(t *testing.T) {
	bumped, err := Parse("1733312345.001 12 10.0.0.5 TCP_MISS/200 GET https://github.com/acme/repo/archive/x.zip?y=1 application/zip bump -")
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

	spliced, err := Parse("1733312345.001 12 10.0.0.5 TCP_TUNNEL/200 CONNECT bank.example:443 - splice -")
	if err != nil || spliced.TLSHandling() != "splice" || URLPrefixes(spliced) != nil {
		t.Errorf("spliced entry %+v, %v", spliced, err)
	}

	violation, err := Parse("1733312345.001 0 10.0.0.5 NONE_NONE/400 NONE error:invalid-request - bump ERR_PROTOCOL_UNKNOWN")
	if err != nil {
		t.Fatal(err)
	}
	if !violation.Denied || !violation.ProtocolError() {
		t.Errorf("protocol violation not denied: %+v", violation)
	}

	for _, line := range []string{
		"1733312345.001 12 10.0.0.5 TCP_MISS/200 GET http://a.example/ - BUMP -",
		"1733312345.001 12 10.0.0.5 TCP_MISS/200 GET http://a.example/ - bump ERR;X",
		"1733312345.001 12 10.0.0.5 TCP_MISS/200 GET http://a.example/ - bump",
	} {
		if _, err := Parse(line); err == nil {
			t.Errorf("accepted %q", line)
		}
	}
}
