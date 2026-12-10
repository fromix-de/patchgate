package web

import (
	"math"
	"testing"

	"github.com/fromix-de/patchgate/internal/rule"
)

func TestBarSplitsWidthWithGaps(t *testing.T) {
	parts := bar([]string{"a", "b", "c"}, []int{2, 0, 998})
	if len(parts) != 2 || parts[0].Class != "a" || parts[1].Class != "c" {
		t.Fatalf("parts = %+v", parts)
	}
	if parts[0].W < 4 {
		t.Errorf("small part narrower than 4: %v", parts[0].W)
	}
	end := parts[1].X + parts[1].W
	if math.Abs(end-barWidth) > 0.001 || math.Abs(parts[1].X-(parts[0].W+4)) > 0.001 {
		t.Errorf("parts do not fill the bar: %+v", parts)
	}
	if bar([]string{"a"}, []int{0}) != nil {
		t.Error("empty bar has parts")
	}
}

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
