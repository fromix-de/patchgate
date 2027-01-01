package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	core "github.com/fromix-de/libgate/store"
	"github.com/fromix-de/libgate/webui"
)

// TestDocumentation checks that an administrator gets the documentation of
// the system as PDF, that it holds the chapters of patchGate and the note
// on IT-Grundschutz, and that the audit log has the checksum of exactly the
// delivered file. A viewer is refused.
func TestDocumentation(t *testing.T) {
	env := newTestEnv(t)
	form := url.Values{"days": {"90"}, webui.CSRFField: {env.browsers.Token(env.admin.Username)}}
	if response := env.do(t, http.MethodPost, "/documentation", &env.viewer, url.Values{"days": {"90"}, webui.CSRFField: {env.browsers.Token(env.viewer.Username)}}, nil); response.Code != http.StatusForbidden {
		t.Errorf("viewer: status = %d", response.Code)
	}
	if response := env.do(t, http.MethodGet, "/documentation", &env.viewer, nil, nil); response.Code != http.StatusForbidden {
		t.Errorf("viewer page: status = %d", response.Code)
	}
	response := env.do(t, http.MethodPost, "/documentation", &env.admin, form, nil)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/pdf" {
		t.Fatalf("status = %d, header %v, body %s", response.Code, response.Header(), response.Body.String())
	}
	if got := response.Header().Get("Content-Disposition"); !strings.HasPrefix(got, `attachment; filename="system-documentation-`) {
		t.Errorf("content disposition = %q", got)
	}
	body := response.Body.Bytes()
	if path := os.Getenv("SYSTEMDOC_OUT"); path != "" {
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []string{"%PDF-", "NET.3.2.A2", "without gateOS", "without guarantee", "settings.yaml"} {
		if !bytes.Contains(body, []byte(want)) {
			t.Errorf("documentation misses %q", want)
		}
	}
	entries, err := env.store.Q().ListAudit(context.Background(), core.AuditFilter{Action: "documentation.create"}, 0, 5)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	checksum := hex.EncodeToString(sum[:])
	if len(entries) != 1 || entries[0].Username != env.admin.Username || !strings.HasSuffix(entries[0].Details, "sha256="+checksum) {
		t.Errorf("audit entries = %+v", entries)
	}
	if page := env.do(t, http.MethodGet, "/documentation", &env.admin, nil, nil).Body.String(); !strings.Contains(page, checksum) {
		t.Error("page does not list the created document")
	}
	if response := env.do(t, http.MethodPost, "/documentation", &env.admin, url.Values{"days": {"7"}, webui.CSRFField: {env.browsers.Token(env.admin.Username)}}, nil); response.Code != http.StatusSeeOther {
		t.Errorf("unknown period: status = %d", response.Code)
	}
}
