package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	core "github.com/fromix-de/libgate/report"
	"github.com/fromix-de/libgate/systemdoc"
	"github.com/fromix-de/patchgate/internal/locales"
	"github.com/fromix-de/patchgate/internal/store"
)

// TestWriteListsApprovals checks that the documentation names the allow
// list with its entries, the host with its sources and the ports, in the
// language of the translator.
func TestWriteListsApprovals(t *testing.T) {
	f := newFixture(t)
	host := f.client("203.0.113.10", "web01")
	servers := f.group("Servers", host)
	debian := f.preset("Debian", ".debian.org")
	f.must(f.q.SetAssignments(f.ctx, store.GroupTarget(servers), []int64{debian}, "admin", f.now))
	f.rule(store.ClientTarget(host), ".debian.org", time.Time{}, false)
	f.must(f.q.PutPort(f.ctx, store.Port{Port: 443, Protocol: "https"}))
	f.client("203.0.113.99", "")

	catalog, err := locales.Load("", "en")
	if err != nil {
		t.Fatal(err)
	}
	data := f.build()
	document := systemdoc.Document{ID: "DOK-1", Contributions: []systemdoc.Contribution{{Parts: []systemdoc.Part{
		{Chapter: systemdoc.Function, Write: func(w *systemdoc.Writer) { Write(w, data) }}}}}}
	var out bytes.Buffer
	meta := core.Meta{Product: "patchGate", Version: "1.0.0", Hostname: "proxy01", GeneratedBy: "auditor", GeneratedAt: f.now, Location: time.UTC}
	if err := systemdoc.Render(&out, document, meta, Palette, catalog.Translator("en")); err != nil {
		t.Fatal(err)
	}
	content := out.String()
	for _, want := range []string{
		"(6.1  Approvals in force)", "(6.2  Allow lists in use)", "(Debian)", "(Group Servers, hosts: 1)",
		"(web01)", "(203.0.113.10)", "(.debian.org)", "Rule of the host)", "Allow list Debian through",
		"(No approvals. All requests of this host are blocked.)", "(443)",
	} {
		if !strings.Contains(content, want) {
			t.Errorf("documentation misses %q", want)
		}
	}
}
