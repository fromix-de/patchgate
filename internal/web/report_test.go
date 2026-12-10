package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"
)

// TestRulesReportForViewer checks that a viewer can export the report, that
// the response is a PDF and that the audit log holds the checksum of exactly
// the delivered file.
func TestRulesReportForViewer(t *testing.T) {
	env := newTestEnv(t)
	response := env.do(t, http.MethodGet, "/rules/report.pdf", &env.viewer, nil, nil)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", response.Code, response.Body.String())
	}
	if got := response.Header().Get("Content-Type"); got != "application/pdf" {
		t.Errorf("content type = %q", got)
	}
	if got := response.Header().Get("Content-Disposition"); !strings.HasPrefix(got, `attachment; filename="approval-report-`) {
		t.Errorf("content disposition = %q", got)
	}
	body := response.Body.Bytes()
	if !bytes.HasPrefix(body, []byte("%PDF-")) {
		t.Fatalf("body is not a PDF: %q", body[:min(len(body), 20)])
	}
	entries, err := env.store.Q().ListAudit(context.Background(), 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	if len(entries) != 1 || entries[0].Action != "report.export" || entries[0].Username != env.viewer.Username ||
		entries[0].Details != "sha256="+hex.EncodeToString(sum[:]) {
		t.Errorf("audit entries = %+v", entries)
	}
}

// TestRulesPageLinksReport checks the export button on the rules page.
func TestRulesPageLinksReport(t *testing.T) {
	env := newTestEnv(t)
	body := env.do(t, http.MethodGet, "/rules", &env.viewer, nil, nil).Body.String()
	if !strings.Contains(body, `href="/rules/report.pdf"`) {
		t.Error("rules page has no link to the report")
	}
}
