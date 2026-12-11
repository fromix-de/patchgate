package web

// The certificate of the web interface: status, replacement by hand and a
// certificate signed by the organisation's own PKI from a CSR created on
// the system.

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"github.com/fromix-de/patchgate/internal/config"
	"github.com/fromix-de/patchgate/internal/tlscert"
	"github.com/fromix-de/patchgate/internal/validate"
)

// webCertView is the certificate part of the settings tab "web".
type webCertView struct {
	Status tlscert.WebStatus
	Error  string
	// CommonName and Names prefill the CSR form.
	CommonName string
	Names      string
}

// loadWebCertificate describes the certificate of the web interface for
// the tab "web". The CSR form is prefilled with the name the browser used
// and the address the web interface listens on.
func (s *Server) loadWebCertificate(r *http.Request, data *settingsPage) {
	if s.webCerts == nil {
		return
	}
	view := &webCertView{}
	status, err := s.webCerts.Status()
	if err != nil {
		view.Error = err.Error()
	}
	view.Status = status
	host := r.Host
	if name, _, err := net.SplitHostPort(r.Host); err == nil {
		host = name
	}
	view.CommonName = host
	names := []string{host}
	if name, _, err := net.SplitHostPort(config.ListenAddress(data.Values.Web.Listen)); err == nil {
		if address, err := netip.ParseAddr(name); err == nil && !address.IsUnspecified() && address.String() != host {
			names = append(names, address.String())
		}
	}
	view.Names = strings.Join(names, ", ")
	data.WebCert = view
}

// handleWebCertificate runs one action on the certificate of the web
// interface: csr, install, discard or reload.
func (s *Server) handleWebCertificate(w http.ResponseWriter, r *http.Request) {
	if s.webCerts == nil {
		http.NotFound(w, r)
		return
	}
	action := r.PathValue("action")
	var err error
	var details string
	switch action {
	case "csr":
		var request tlscert.WebCSRRequest
		if request, err = webCSRRequest(r); err == nil {
			err = s.webCerts.CreateCSR(request)
		}
		details = fmt.Sprintf("cn=%q names=%d key=%s", request.CommonName, len(request.DNSNames)+len(request.Addresses), request.KeyType)
	case "install":
		var upload []byte
		if upload, err = readCertificateUpload(r); err == nil {
			err = s.webCerts.Install(upload, s.now())
		}
	case "discard":
		err = s.webCerts.Discard()
	case "reload":
		err = s.webCerts.Reload()
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.settingsError(w, r, "web", s.live.Values(), err.Error())
		return
	}
	if err := s.audit(r.Context(), s.store.Q(), r, "webcert."+action, details); err != nil {
		s.logger.Error("audit failed", "error", err)
	}
	if action == "install" || action == "reload" {
		// The browser keeps its connection, which still carries the previous
		// certificate. Closing it makes the redirect use a new connection.
		w.Header().Set("Connection", "close")
	}
	redirect(w, r, "/settings?tab=web", "webcert_"+action)
}

// webCSRRequest reads the CSR form. Names are separated by commas or
// spaces; IP addresses become IP entries, everything else must be a host
// name.
func webCSRRequest(r *http.Request) (tlscert.WebCSRRequest, error) {
	request := tlscert.WebCSRRequest{
		CommonName:   strings.TrimSpace(r.PostFormValue("common_name")),
		Organization: strings.TrimSpace(r.PostFormValue("organization")),
		KeyType:      r.PostFormValue("key_type"),
	}
	for _, name := range strings.FieldsFunc(r.PostFormValue("names"), func(c rune) bool { return c == ',' || c == ' ' || c == '\n' || c == '\r' || c == '\t' }) {
		if address, err := netip.ParseAddr(name); err == nil {
			request.Addresses = append(request.Addresses, address)
			continue
		}
		host, err := validate.Hostname(name)
		if err != nil {
			return request, fmt.Errorf("%q is neither a host name nor an IP address", name)
		}
		request.DNSNames = append(request.DNSNames, host)
	}
	return request, request.Validate()
}

// handleDownloadWebCSR returns the pending CSR of the web interface.
func (s *Server) handleDownloadWebCSR(w http.ResponseWriter, r *http.Request) {
	if s.webCerts == nil {
		http.NotFound(w, r)
		return
	}
	status, err := s.webCerts.Status()
	if err != nil || status.Pending == nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/pkcs10")
	w.Header().Set("Content-Disposition", `attachment; filename="patchgate-web.csr"`)
	_, _ = w.Write([]byte(status.Pending.CSR))
}
