package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/fromix-de/patchgate/internal/i18n"
	"github.com/fromix-de/patchgate/internal/store"
)

// TestRenderWritesAllSections checks that the PDF names the system, the
// allow list with its entries, the host with its sources and the page
// numbers, in the language of the translator.
func TestRenderWritesAllSections(t *testing.T) {
	f := newFixture(t)
	host := f.client("10.0.0.10", "web01")
	servers := f.group("Servers", host)
	debian := f.preset("Debian", ".debian.org")
	f.must(f.q.SetAssignments(f.ctx, store.GroupTarget(servers), []int64{debian}, "admin", f.now))
	f.rule(store.ClientTarget(host), ".debian.org", time.Time{}, false)
	f.must(f.q.PutPort(f.ctx, store.Port{Port: 443, Protocol: "https"}))
	f.client("10.0.0.99", "")

	catalog, err := i18n.Load("", "en")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	meta := Meta{Product: "patchGate", Version: "1.0.0", Hostname: "proxy01", GeneratedBy: "auditor",
		GeneratedAt: f.now, Location: time.UTC}
	if err := Render(&out, f.build(), meta, catalog.Translator("en")); err != nil {
		t.Fatal(err)
	}
	content := out.String()
	for _, want := range []string{
		"(Approval report)", "(proxy01)", "(patchGate 1.0.0)", "(2026-12-09 12:00 by auditor)",
		"(1. Allow lists in use)", "(Debian)", "(Group Servers, hosts: 1)",
		"(web01)", "(10.0.0.10)", "(.debian.org)", "Rule of the host)", "Allow list Debian through",
		"(No approvals. All requests of this host are blocked.)", "(443)", "(Page 1 of ",
	} {
		if !strings.Contains(content, want) {
			t.Errorf("report misses %q", want)
		}
	}
}
