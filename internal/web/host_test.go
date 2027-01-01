package web

import (
	"testing"

	"github.com/fromix-de/patchgate/internal/rule"
)

func TestEffectiveSplitsExceptionsAndLists(t *testing.T) {
	var e effective
	e.add(effectiveRow{Kind: rule.Domain, Value: "a.example", Source: "direct"})
	e.add(effectiveRow{Kind: rule.Wildcard, Value: ".debian.org", Source: "preset", PresetID: 1, Preset: "Debian", GroupID: 7, GroupName: "Linux"})
	e.add(effectiveRow{Kind: rule.Wildcard, Value: ".debian.net", Source: "preset", PresetID: 1, Preset: "Debian", GroupID: 7, GroupName: "Linux"})
	e.add(effectiveRow{Kind: rule.Domain, Value: "z.example", Source: "preset", PresetID: 2, Preset: "Own", GroupID: 0})
	e.add(effectiveRow{Kind: rule.Domain, Value: "b.example", Source: "group", GroupID: 7, GroupName: "Linux"})
	e.finish()
	if got := e.Exceptions(); len(got) != 2 || got[0].Value != "a.example" || got[1].Value != "b.example" {
		t.Errorf("exceptions = %+v", got)
	}
	lists := e.Lists()
	if len(lists) != 2 || lists[0].Preset != "Own" || lists[1].Preset != "Debian" {
		t.Fatalf("lists = %+v", lists)
	}
	if rows := lists[1].Rows; len(rows) != 2 || rows[0].Value != ".debian.net" {
		t.Errorf("rows of Debian = %+v", rows)
	}
	if origin := e.Origin(); len(origin) != 3 || origin[2].Count != 3 {
		t.Errorf("origin = %+v", origin)
	}
}

func TestLogRowURLParts(t *testing.T) {
	row := logRow{}
	row.URL, row.Host = "http://ftp.example.org/pool/a.deb", "ftp.example.org"
	parts := row.URLParts()
	if parts.Before != "http://" || parts.Host != "ftp.example.org" || parts.After != "/pool/a.deb" {
		t.Errorf("parts = %+v", parts)
	}
	row.Host = "other.example"
	if parts := row.URLParts(); parts.Before != row.URL || parts.Host != "" {
		t.Errorf("parts without host = %+v", parts)
	}
}
