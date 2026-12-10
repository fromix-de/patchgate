package web

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"regexp"

	"github.com/fromix-de/patchgate/internal/report"
)

// unsafeFileChars are replaced in the host name part of the file name.
var unsafeFileChars = regexp.MustCompile(`[^A-Za-z0-9.-]`)

// handleRulesReport sends the approval report as PDF. The export is recorded
// in the audit log with the SHA-256 checksum of the file before the file is
// sent, so that an archived report can be matched to its entry.
func (s *Server) handleRulesReport(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := s.now()
	data, err := report.Build(ctx, s.store.Q(), now)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	meta := report.Meta{
		Product:     s.conf().Product.Name,
		Version:     s.version,
		Hostname:    s.hostname,
		GeneratedBy: currentUser(r).Username,
		GeneratedAt: now,
		Location:    s.live.Location(),
		TLSActive:   s.tlsActive(),
	}
	var buffer bytes.Buffer
	if err := report.Render(&buffer, data, meta, s.renderer.translator(r)); err != nil {
		s.serverError(w, r, err)
		return
	}
	sum := sha256.Sum256(buffer.Bytes())
	if err := s.audit(ctx, s.store.Q(), r, "report.export", "sha256="+hex.EncodeToString(sum[:])); err != nil {
		s.serverError(w, r, err)
		return
	}
	name := "approval-report-" + unsafeFileChars.ReplaceAllString(s.hostname, "_") + "-" + now.In(meta.Location).Format("2006-01-02-1504") + ".pdf"
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	if _, err := buffer.WriteTo(w); err != nil {
		s.logger.Debug("writing report failed", "error", err)
	}
}
