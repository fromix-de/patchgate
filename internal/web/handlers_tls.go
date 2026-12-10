package web

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/fromix-de/patchgate/internal/config"
	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/settings"
	"github.com/fromix-de/patchgate/internal/store"
	"github.com/fromix-de/patchgate/internal/tlscert"
	"github.com/fromix-de/patchgate/internal/validate"
)

type tlsPage struct {
	State      tlscert.State
	Cert       certModeView // the selected mode
	CertReady  bool         // the selected mode has a usable certificate
	PortLines  []string
	CertError  string // the helper did not answer
	Ports      []store.Port
	Exceptions []store.TLSException
	Kinds      []rule.Kind
	Protocols  []string
}

// tlsSettingsPath is the settings tab that sets up TLS inspection: switch,
// proxy address and certificate.
const tlsSettingsPath = "/settings?tab=tls"

// tlsState returns the effective state of TLS inspection.
func (s *Server) tlsState() tlscert.State {
	if s.tls == nil {
		return tlscert.State{}
	}
	return s.tls.State()
}

// tlsActive reports whether TLS inspection is in effect.
func (s *Server) tlsActive() bool {
	return s.tlsState().Active
}

// handlePorts shows the port table.
func (s *Server) handlePorts(w http.ResponseWriter, r *http.Request) {
	data := tlsPage{State: s.tlsState(), Protocols: rule.Protocols}
	var err error
	if data.Ports, err = s.store.Q().ListPorts(r.Context()); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.renderer.render(w, r, http.StatusOK, "ports", "nav.ports", data)
}

// handleTLS shows the state of TLS inspection and the destinations that are
// never decrypted. The setup is in the settings (tlsSettingsPath). The
// certificate status is read fresh from the helper.
func (s *Server) handleTLS(w http.ResponseWriter, r *http.Request) {
	var status tlscert.Status
	var certErr error
	if s.certs != nil {
		if status, certErr = s.certs.Status(r.Context()); certErr != nil {
			s.logger.Warn("reading the certificate status failed", "error", certErr)
		}
	}
	data := s.tlsPageData(status)
	if certErr != nil {
		data.CertError = certErr.Error()
	}
	s.renderTLS(w, r, data)
}

func (s *Server) tlsPageData(status tlscert.Status) tlsPage {
	data := tlsPage{State: s.tlsState(), PortLines: status.PortLines,
		Kinds: rule.DomainKinds, Protocols: rule.Protocols}
	for _, view := range s.certModeViews(status, data.State.Mode) {
		if view.Selected {
			data.Cert = view
		}
	}
	data.CertReady = data.State.Known && data.Cert.Status.Usable()
	return data
}

// certModeView is the certificate of one mode.
type certModeView struct {
	Mode     string
	Selected bool
	Status   tlscert.ModeStatus
	Days     int  // days until the certificate expires
	Expiring bool // within the warning period of the settings
}

// certContext is the template context of a certificate.
type certContext struct {
	Page Page
	View certModeView
}

// certModeViews describes the certificates of all modes.
func (s *Server) certModeViews(status tlscert.Status, selected string) []certModeView {
	now := s.now()
	warn := time.Duration(s.live.Values().Anomalies.Certificate.WarnDays) * 24 * time.Hour
	views := make([]certModeView, 0, len(config.TLSModes))
	for _, mode := range config.TLSModes {
		view := certModeView{Mode: mode, Selected: mode == selected, Status: status.Mode(mode)}
		if cert := view.Status.Cert; cert != nil {
			view.Days = int(cert.NotAfter.Sub(now) / (24 * time.Hour))
			view.Expiring = view.Status.ExpiresWithin(now, warn)
		}
		views = append(views, view)
	}
	return views
}

func (s *Server) renderTLS(w http.ResponseWriter, r *http.Request, data tlsPage) {
	var err error
	if data.Exceptions, err = s.store.Q().ListTLSExceptions(r.Context()); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.renderer.render(w, r, http.StatusOK, "tls", "nav.tls", data)
}

// handleProxyListen stores the proxy address. While TLS inspection is
// switched on, the address must contain an IP address.
func (s *Server) handleProxyListen(w http.ResponseWriter, r *http.Request) {
	values := s.live.Values()
	values.Proxy.Listen = strings.TrimSpace(r.PostFormValue("listen"))
	if err := config.ValidateProxyListen(values.Proxy.Listen, values.TLS.Enabled); err != nil {
		s.fail(w, r, tlsSettingsPath, fmt.Errorf("%w: %v", errProxyListen, err))
		return
	}
	s.saveTLSValues(w, r, values, "tls.listen", "listen="+values.Proxy.Listen)
}

// handleTLSEnable switches TLS inspection on or off. Switching on needs a
// usable certificate of the selected mode and a proxy address with an IP
// address; switching off is always possible.
func (s *Server) handleTLSEnable(w http.ResponseWriter, r *http.Request) {
	values := s.live.Values()
	enable := formBool(r, "enabled")
	if enable && !values.TLS.Enabled {
		if err := s.checkTLSReady(r.Context(), values); err != nil {
			s.fail(w, r, tlsSettingsPath, err)
			return
		}
	}
	values.TLS.Enabled = enable
	s.saveTLSValues(w, r, values, "tls.switch", fmt.Sprintf("enabled=%t", enable))
}

// checkTLSReady reports why TLS inspection can not be switched on yet.
func (s *Server) checkTLSReady(ctx context.Context, values settings.Values) error {
	if err := config.ValidateProxyListen(values.Proxy.Listen, true); err != nil {
		return fmt.Errorf("%w: %v", errProxyListen, err)
	}
	if s.certs == nil {
		return errTLSCertificate
	}
	status, err := s.certs.Status(ctx)
	if err != nil {
		return err
	}
	if !status.Mode(values.TLS.Mode).Usable() {
		return errTLSCertificate
	}
	return nil
}

// saveTLSValues stores changed TLS values, records them in the audit log
// and applies the resulting Squid configuration. A change of the proxy port
// or of the TLS state restarts Squid.
func (s *Server) saveTLSValues(w http.ResponseWriter, r *http.Request, values settings.Values, action, details string) {
	ctx := r.Context()
	if err := s.live.Save(values, s.catalog.Languages()); err != nil {
		s.fail(w, r, tlsSettingsPath, err)
		return
	}
	if err := s.audit(ctx, s.store.Q(), r, action, details); err != nil {
		s.logger.Error("audit failed", "error", err)
	}
	if err := s.applier.Sync(ctx); err != nil {
		s.fail(w, r, tlsSettingsPath, err)
		return
	}
	redirect(w, r, tlsSettingsPath, "saved")
}

// handleDownloadCA sends the public certificate of a mode (?mode=, default
// the selected one) for distribution to the clients: ca.pem with the whole
// chain, ca.crt as DER. A certificate can be distributed before TLS
// inspection is switched on. The private key never leaves the helper.
func (s *Server) handleDownloadCA(w http.ResponseWriter, r *http.Request) {
	if s.certs == nil {
		http.NotFound(w, r)
		return
	}
	mode := r.URL.Query().Get("mode")
	if !config.ValidTLSMode(mode) {
		mode = s.tlsState().Mode
	}
	status, err := s.certs.CachedOrFetch(r.Context(), certCacheAge, s.now())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	cert := status.Mode(mode).Cert
	if cert == nil {
		http.NotFound(w, r)
		return
	}
	name := "patchgate-ca"
	if strings.HasSuffix(r.URL.Path, ".crt") {
		der, err := tlscert.FirstCertificateDER(cert.PEM)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		w.Header().Set("Content-Type", "application/pkix-cert")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.crt"`)
		if _, err := w.Write(der); err != nil {
			s.logger.Warn("sending the CA certificate failed", "error", err)
		}
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.pem"`)
	if _, err := io.WriteString(w, cert.PEM); err != nil {
		s.logger.Warn("sending the CA certificate failed", "error", err)
	}
}

// handlePutPort adds a port or changes its protocol.
func (s *Server) handlePutPort(w http.ResponseWriter, r *http.Request) {
	port, err := parsePort(r.PostFormValue("port"))
	if err != nil {
		s.fail(w, r, "/ports", err)
		return
	}
	protocol := r.PostFormValue("protocol")
	if !rule.ValidProtocol(protocol) {
		s.fail(w, r, "/ports", rule.ErrInvalidOverride)
		return
	}
	note, err := validate.Text(r.PostFormValue("note"), 200)
	if err != nil {
		s.fail(w, r, "/ports", err)
		return
	}
	ctx := r.Context()
	err = s.applier.Change(ctx, func(q store.Queries) error {
		if err := q.PutPort(ctx, store.Port{Port: port, Protocol: protocol, Note: note}); err != nil {
			return err
		}
		return s.audit(ctx, q, r, "port.put", fmt.Sprintf("port=%d protocol=%s", port, protocol))
	})
	if err != nil {
		s.fail(w, r, "/ports", err)
		return
	}
	redirect(w, r, "/ports", "saved")
}

func (s *Server) handleDeletePort(w http.ResponseWriter, r *http.Request) {
	port, err := parsePort(r.PathValue("port"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	err = s.applier.Change(ctx, func(q store.Queries) error {
		if err := q.DeletePort(ctx, port); err != nil {
			return err
		}
		return s.audit(ctx, q, r, "port.delete", fmt.Sprintf("port=%d", port))
	})
	if err != nil {
		s.fail(w, r, "/ports", err)
		return
	}
	redirect(w, r, "/ports", "deleted")
}

func parsePort(value string) (int, error) {
	value = strings.TrimSpace(value)
	port, err := strconv.Atoi(value)
	if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != value {
		return 0, rule.ErrInvalidOverride
	}
	return port, nil
}

// handleAddTLSException adds a destination that is never decrypted.
func (s *Server) handleAddTLSException(w http.ResponseWriter, r *http.Request) {
	kind, err := rule.ParseKind(r.PostFormValue("kind"))
	if err != nil || !kind.IsDomainKind() {
		s.fail(w, r, "/tls", rule.ErrUnknownKind)
		return
	}
	value, err := rule.Normalize(kind, r.PostFormValue("value"))
	if err != nil {
		s.fail(w, r, "/tls", err)
		return
	}
	note, err := validate.Text(r.PostFormValue("note"), 200)
	if err != nil {
		s.fail(w, r, "/tls", err)
		return
	}
	ctx := r.Context()
	err = s.applier.Change(ctx, func(q store.Queries) error {
		if _, err := q.AddTLSException(ctx, kind, value, note, currentUser(r).Username, s.now()); err != nil {
			return err
		}
		return s.audit(ctx, q, r, "tls.exception.add", fmt.Sprintf("%s %s", kind, value))
	})
	if err != nil {
		s.fail(w, r, "/tls", err)
		return
	}
	redirect(w, r, "/tls", "saved")
}

func (s *Server) handleDeleteTLSException(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	err := s.applier.Change(ctx, func(q store.Queries) error {
		existing, err := q.TLSExceptionByID(ctx, id)
		if err != nil {
			return err
		}
		if err := q.DeleteTLSException(ctx, id); err != nil {
			return err
		}
		return s.audit(ctx, q, r, "tls.exception.delete", fmt.Sprintf("%s %s", existing.Kind, existing.Value))
	})
	if err != nil {
		s.fail(w, r, "/tls", err)
		return
	}
	redirect(w, r, "/tls", "deleted")
}

// tlsSwitch handles the TLS checkbox of groups.
type tlsSwitch struct {
	kind   string // group or preset
	back   string // detail page path prefix
	exists func(context.Context, store.Queries, int64) error
	set    func(context.Context, store.Queries, int64, bool) error
}

var tlsSwitches = map[string]tlsSwitch{
	"group": {kind: "group", back: "/groups/",
		exists: func(ctx context.Context, q store.Queries, id int64) error { _, err := q.GroupByID(ctx, id); return err },
		set: func(ctx context.Context, q store.Queries, id int64, on bool) error {
			return q.SetGroupTLSBump(ctx, id, on)
		}},
}

// handleTLSSwitch returns the handler for one kind of TLS checkbox. The form
// field "tls" is "on" when checked.
func (s *Server) handleTLSSwitch(kind string) http.HandlerFunc {
	toggle := tlsSwitches[kind]
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := pathID(r, "id")
		if !ok {
			http.NotFound(w, r)
			return
		}
		back := backTo(r, toggle.back+strconv.FormatInt(id, 10))
		on := r.PostFormValue("tls") == "on"
		ctx := r.Context()
		err := s.applier.Change(ctx, func(q store.Queries) error {
			if err := toggle.exists(ctx, q, id); err != nil {
				return err
			}
			if err := toggle.set(ctx, q, id, on); err != nil {
				return err
			}
			return s.audit(ctx, q, r, toggle.kind+".tls", fmt.Sprintf("%s=%d on=%t", toggle.kind, id, on))
		})
		if err != nil {
			s.fail(w, r, back, err)
			return
		}
		redirect(w, r, back, "saved")
	}
}

// handlePresetTLSMode sets how connections to the destinations of a list
// are handled: inherit, bump (always decrypt) or splice (never decrypt).
func (s *Server) handlePresetTLSMode(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.NotFound(w, r)
		return
	}
	back := backTo(r, "/presets/"+strconv.FormatInt(id, 10))
	mode, valid := store.ParseTLSMode(r.PostFormValue("mode"))
	if !valid {
		s.fail(w, r, back, store.ErrInvalidTLSMode)
		return
	}
	ctx := r.Context()
	err := s.applier.Change(ctx, func(q store.Queries) error {
		if _, err := q.PresetByID(ctx, id); err != nil {
			return err
		}
		if err := q.SetPresetTLSMode(ctx, id, mode); err != nil {
			return err
		}
		return s.audit(ctx, q, r, "preset.tls", fmt.Sprintf("preset=%d mode=%s", id, mode))
	})
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	redirect(w, r, back, "saved")
}

// handleClientTLSMode sets the TLS mode of a host: inherit, bump or splice.
func (s *Server) handleClientTLSMode(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.NotFound(w, r)
		return
	}
	back := backTo(r, "/clients/"+strconv.FormatInt(id, 10))
	mode, valid := store.ParseTLSMode(r.PostFormValue("mode"))
	if !valid {
		s.fail(w, r, back, store.ErrInvalidTLSMode)
		return
	}
	ctx := r.Context()
	err := s.applier.Change(ctx, func(q store.Queries) error {
		if _, err := q.ClientByID(ctx, id); err != nil {
			return err
		}
		if err := q.SetClientTLSMode(ctx, id, mode); err != nil {
			return err
		}
		return s.audit(ctx, q, r, "client.tls", fmt.Sprintf("client=%d mode=%s", id, mode))
	})
	if err != nil {
		s.fail(w, r, back, err)
		return
	}
	redirect(w, r, back, "saved")
}
