package web

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/fromix-de/libgate/cert"
	coresettings "github.com/fromix-de/libgate/settings"
	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/patchgate/internal/config"
	"github.com/fromix-de/patchgate/internal/settings"
	"github.com/fromix-de/patchgate/internal/squidconf"
	"github.com/fromix-de/patchgate/internal/tlscert"
)

// The settings tabs of patchGate: the thresholds of the anomaly indicators
// and the setup of TLS inspection.

// tlsTab is the data of the tab "tls".
type tlsTab struct {
	CertModes []certModeView
	Pending   *cert.Pending
	CertError string
	// TLSSetup is the state of TLS inspection with its setup steps.
	TLSSetup tlsPage
	Validity []int
	// Exceptions are the destinations that are never decrypted.
	Exceptions webui.EditTable
}

// settingsTabs returns the settings tabs of patchGate.
func (s *Server) settingsTabs() map[string]webui.SettingsTab {
	return map[string]webui.SettingsTab{
		"anomalies": webui.AnomalyTab(s.Server, s.live, parseAnomalies),
		"tls":       {Load: func(r *http.Request) (any, error) { return s.loadTLSTab(r) }},
		"ports":     {Load: s.loadPortsTab},
		"parent":    {Load: s.loadParentTab, Save: s.saveParent},
		"errorpage": {Load: s.loadErrorPageTab, Save: s.saveErrorPage},
	}
}

// loadTLSTab reads the certificate status of all modes and the setup state
// of TLS inspection. Without a status the modes are still listed, so that
// one can be selected.
func (s *Server) loadTLSTab(r *http.Request) (tlsTab, error) {
	ctx := r.Context()
	data := tlsTab{Validity: cert.ValidityYears}
	var status tlscert.Status
	var err error
	if s.certs == nil {
		data.CertError = "no certificate helper"
	} else if status, err = s.certs.Status(ctx); err != nil {
		data.CertError = err.Error()
	}
	data.Pending = status.Pending
	data.CertModes = s.certModeViews(status, s.live.Values().TLS.Mode)
	data.TLSSetup = s.tlsPageData(status)
	exceptions, err := s.store.Q().ListTLSExceptions(ctx)
	if err != nil {
		return data, err
	}
	data.Exceptions = s.tlsExceptionTable(s.Renderer.Translator(r).T, exceptions, data.TLSSetup.CertReady)
	return data, nil
}

func parseAnomalies(r *http.Request, values *settings.Values) error {
	a := &values.Anomalies
	a.CountIgnored = webui.FormBool(r, "count_ignored")
	a.BlockSpike.Enabled = webui.FormBool(r, "block_spike")
	a.FanOut.Enabled = webui.FormBool(r, "fan_out")
	a.IPTargets.Enabled = webui.FormBool(r, "ip_destinations")
	a.UnusualHour.Enabled = webui.FormBool(r, "unusual_hour")
	a.DeniedPorts.Enabled = webui.FormBool(r, "denied_ports")
	a.SilentHosts.Enabled = webui.FormBool(r, "silent_hosts")
	factor, err := webui.FormFloat(r, "block_spike_factor")
	if err != nil {
		return err
	}
	a.BlockSpike.Factor = factor
	fields := []struct {
		name   string
		target *int
	}{
		{"block_spike_baseline", &a.BlockSpike.BaselineDays},
		{"block_spike_min", &a.BlockSpike.MinBlocks},
		{"fan_out_destinations", &a.FanOut.Destinations},
		{"ip_destinations_min", &a.IPTargets.MinRequests},
		{"unusual_hour_min", &a.UnusualHour.MinRequests},
		{"unusual_hour_baseline", &a.UnusualHour.BaselineDays},
		{"denied_ports_min", &a.DeniedPorts.MinRequests},
		{"silent_hosts_days", &a.SilentHosts.Days},
		{"certificate_warn_days", &a.Certificate.WarnDays},
	}
	for _, field := range fields {
		if *field.target, err = webui.FormInt(r, field.name); err != nil {
			return err
		}
	}
	return nil
}

// systemValues lists the values of patchGate that can only be changed in
// config.yaml.
func (s *Server) systemValues() []webui.SystemValue {
	cfg := s.live.Base()
	return []webui.SystemValue{
		{Key: "squid.main_config", Value: cfg.Squid.MainConfig},
		{Key: "squid.conf_dir", Value: cfg.Squid.ConfDir},
		{Key: "squid.whitelist_dir", Value: cfg.Squid.WhitelistDir},
		{Key: "squid.access_log", Value: cfg.Squid.AccessLog},
		{Key: "tls_inspection.cert_file", Value: cfg.TLS.CertFile},
		{Key: "tls_inspection.key_file", Value: keyFileText(cfg.TLS.KeyFile)},
		{Key: "tls_inspection.dir", Value: cfg.TLS.Dir},
		{Key: "tls_inspection.cert_db", Value: cfg.TLS.CertDB},
	}
}

func keyFileText(path string) string {
	if path == "" {
		return "(cert_file)"
	}
	return path
}

// handleCertificate runs one action of the certificate helper. When the
// certificate of the selected mode changed, Squid is brought in line.
func (s *Server) handleCertificate(w http.ResponseWriter, r *http.Request) {
	back := tlsSettingsPath
	if s.certs == nil {
		s.Fail(w, r, back, webui.ErrInvalidInput)
		return
	}
	ctx := r.Context()
	action := r.PathValue("action")
	wasActive := s.tlsActive()
	var err error
	var details string
	switch action {
	case "refresh":
		if _, err = s.certs.Status(ctx); err == nil {
			err = s.applier.Sync(ctx)
		}
	case "mode":
		mode := r.PostFormValue("mode")
		err = s.selectCertificateMode(ctx, mode)
		details = "mode=" + mode
	case "csr":
		request := certificateRequest(r)
		if err = request.Validate(); err != nil {
			err = fmt.Errorf("%w: %v", webui.ErrInvalidInput, err)
			break
		}
		_, err = s.certs.CreateCSR(ctx, request)
		details = fmt.Sprintf("cn=%q key=%s", request.CommonName, request.KeyType)
	case "install":
		var upload []byte
		if upload, err = webui.ReadCertificateUpload(r); err == nil {
			if _, err = s.certs.Install(ctx, upload); err == nil {
				err = s.activateCertificate(ctx, config.TLSModeCSR, wasActive)
			}
		}
	case "discard":
		_, err = s.certs.Discard(ctx)
	case "ca":
		request := cert.CARequest{CSRRequest: certificateRequest(r)}
		request.ValidityYears, err = webui.FormInt(r, "validity_years")
		if err == nil {
			if err = request.Validate(); err != nil {
				err = fmt.Errorf("%w: %v", webui.ErrInvalidInput, err)
			}
		}
		if err != nil {
			break
		}
		if _, err = s.certs.CreateCA(ctx, request); err == nil {
			err = s.activateCertificate(ctx, config.TLSModeLocalCA, wasActive)
		}
		details = fmt.Sprintf("cn=%q key=%s years=%d", request.CommonName, request.KeyType, request.ValidityYears)
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		if errors.Is(err, webui.ErrInvalidInput) || coresettings.Outdated(err) || cert.Refused(err) != nil ||
			errors.Is(err, tlscert.ErrListen) || errors.Is(err, squidconf.ErrParse) || errors.Is(err, squidconf.ErrReconfigure) {
			s.Fail(w, r, back, err)
			return
		}
		s.Logger.Warn("certificate action failed", "action", action, "error", err)
		http.Redirect(w, r, webui.WithParam(back, "err", "certificate"), http.StatusSeeOther)
		return
	}
	if action != "refresh" {
		if err := s.Audit(ctx, s.store.Q(), r, "certificate."+action, details); err != nil {
			s.Logger.Error("audit failed", "error", err)
		}
	}
	webui.Redirect(w, r, back, "certificate_"+action)
}

// certificateRequest reads name and key type of a CSR or CA form.
func certificateRequest(r *http.Request) cert.CSRRequest {
	return cert.CSRRequest{CommonName: strings.TrimSpace(r.PostFormValue("common_name")),
		Organization: strings.TrimSpace(r.PostFormValue("organization")), KeyType: r.PostFormValue("key_type")}
}

// activateCertificate brings Squid in line after the certificate of a mode
// was replaced. Only the selected mode matters. If TLS inspection was and
// is in effect, the files keep their names and Squid must be restarted to
// load the new certificate; otherwise the state may have changed and the
// applier restarts Squid when the proxy port changes.
func (s *Server) activateCertificate(ctx context.Context, mode string, wasActive bool) error {
	if mode != s.tlsState().Mode {
		return nil
	}
	if wasActive && s.tlsActive() {
		return s.applier.Restart(ctx)
	}
	return s.applier.Sync(ctx)
}

// selectCertificateMode stores the mode whose certificate Squid signs with
// and applies the resulting configuration. A mode without a usable
// certificate can be selected; TLS inspection then pauses until it is
// usable.
func (s *Server) selectCertificateMode(ctx context.Context, mode string) error {
	if !config.ValidTLSMode(mode) {
		return webui.ErrInvalidInput
	}
	values := s.live.Values()
	values.TLS.Mode = mode
	if err := s.live.Save(values, s.Catalog.Languages()); err != nil {
		return err
	}
	return s.applier.Sync(ctx)
}

// handleDownloadCSR returns the pending certificate signing request.
func (s *Server) handleDownloadCSR(w http.ResponseWriter, r *http.Request) {
	if s.certs == nil {
		http.NotFound(w, r)
		return
	}
	status, err := s.certs.Status(r.Context())
	if err != nil || status.Pending == nil || status.Pending.CSR == "" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/pkcs10")
	w.Header().Set("Content-Disposition", `attachment; filename="patchgate.csr"`)
	_, _ = io.WriteString(w, status.Pending.CSR)
}
