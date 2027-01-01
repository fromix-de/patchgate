package web

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fromix-de/libgate/cert"
	"github.com/fromix-de/libgate/module"
	"github.com/fromix-de/libgate/validate"
	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/patchgate/internal/config"
	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/settings"
	"github.com/fromix-de/patchgate/internal/store"
	"github.com/fromix-de/patchgate/internal/tlscert"
)

type tlsPage struct {
	State     tlscert.State
	Cert      certModeView // the selected mode
	CertReady bool         // the selected mode has a usable certificate
	PortLines []string
}

// tlsSettingsPath is the settings tab that sets up TLS inspection: switch,
// proxy address and certificate.
const (
	tlsSettingsPath   = "/settings?tab=tls"
	tlsExceptionsPath = "/settings/tls/exceptions"
	portsPage         = "/settings?tab=ports"
	portsPath         = "/settings/ports"
)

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

// portsTab is the data of the tab "ports".
type portsTab struct {
	Table     webui.EditTable
	HasTunnel bool // the port table contains a tunnel port
	Protocols []string
	// FirewallError: the packet filter does not allow the current ports.
	FirewallError string
}

func (s *Server) loadPortsTab(r *http.Request) (any, error) {
	ports, err := s.store.Q().ListPorts(r.Context())
	if err != nil {
		return nil, err
	}
	return portsTab{Table: s.portTable(s.Renderer.Translator(r).T, ports), Protocols: rule.Protocols, FirewallError: s.applier.Firewall.Problem(),
		HasTunnel: slices.ContainsFunc(ports, func(p store.Port) bool { return p.Protocol == rule.ProtocolTunnel })}, nil
}

func (s *Server) tlsPageData(status tlscert.Status) tlsPage {
	data := tlsPage{State: s.tlsState(), PortLines: status.PortLines}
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
	Days     int    // days until the certificate expires
	Expiring bool   // within the warning period of the settings
	Until    string // last day of the certificate
}

// certContext is the template context of a certificate.
type certContext struct {
	Page webui.Page
	View certModeView
}

// certModeViews describes the certificates of all modes.
func (s *Server) certModeViews(status tlscert.Status, selected string) []certModeView {
	now := s.Now()
	warn := time.Duration(s.live.Values().Anomalies.Certificate.WarnDays) * 24 * time.Hour
	views := make([]certModeView, 0, len(config.TLSModes))
	for _, mode := range config.TLSModes {
		view := certModeView{Mode: mode, Selected: mode == selected, Status: status.Mode(mode)}
		if certificate := view.Status.Cert; certificate != nil {
			view.Days = int(certificate.NotAfter.Sub(now) / (24 * time.Hour))
			view.Expiring = view.Status.ExpiresWithin(now, warn)
			view.Until = certificate.NotAfter.In(s.Renderer.Location()).Format(time.DateOnly)
		}
		views = append(views, view)
	}
	return views
}

// certTable lists the CAs of all modes. A row opens to its certificate and
// the forms that set it up; the one that needs attention is open.
func certTable(page webui.Page, tab tlsTab) webui.EditTable {
	t := page.L.T
	table := webui.EditTable{ID: "authorities", Columns: []webui.EditColumn{{Label: t("cert.authority"), Width: 40}, {Label: t("cert.state"), Width: 40}}}
	for _, view := range tab.CertModes {
		usable := view.Status.Usable()
		state := webui.EditCell{Mark: "off"}
		switch {
		case tab.CertError != "":
			state.Text = t("cert.unknown")
		case usable && view.Selected && tab.TLSSetup.State.Active:
			state.Mark, state.Text = "on", t("tls.mode_active", view.Until)
		case usable:
			state.Text = t("tls.mode_ready", view.Until)
		case view.Status.Found:
			state.Mark, state.Empty = "bad", t("tls.mode_unusable")
		default:
			state.Text = t("tls.mode_missing")
		}
		if usable && view.Expiring {
			state.Detail = t("tls.cert_expiring", view.Days)
		}
		if view.Selected && state.Mark != "on" {
			state.Badge = t("cert.selected")
		}
		row := webui.EditRow{ID: "mode-" + view.Mode, Verb: t("cert.configure"),
			Cells: []webui.EditCell{{Text: t("cert.mode." + view.Mode)}, state},
			Body: &webui.EditBody{Template: "certbody", Data: certContext{Page: page, View: view},
				Open: tab.CertError == "" && (view.Selected && !usable || view.Mode == config.TLSModeCSR && tab.Pending != nil)}}
		if view.Status.Found {
			row.Verb = t("cert.manage")
		}
		table.Rows = append(table.Rows, row)
	}
	return table
}

// handleProxyListen stores the proxy address. While TLS inspection is
// switched on, the address must contain an IP address.
func (s *Server) handleProxyListen(w http.ResponseWriter, r *http.Request) {
	values := s.live.Values()
	values.Proxy.Listen = strings.Join(strings.Fields(r.PostFormValue("listen")), " ")
	if err := config.ValidateProxyListen(values.Proxy.Listen, values.TLS.Enabled); err != nil {
		s.Fail(w, r, tlsSettingsPath, fmt.Errorf("%w: %v", errProxyListen, err))
		return
	}
	s.saveTLSValues(w, r, values, "tls.listen", "listen="+values.Proxy.Listen)
}

// handleTLSEnable switches TLS inspection on or off. Switching on needs a
// usable certificate of the selected mode and a proxy address with an IP
// address; switching off is always possible.
func (s *Server) handleTLSEnable(w http.ResponseWriter, r *http.Request) {
	values := s.live.Values()
	enable := webui.FormBool(r, "enabled")
	if enable && !values.TLS.Enabled {
		if err := s.checkTLSReady(r.Context(), values); err != nil {
			s.Fail(w, r, tlsSettingsPath, err)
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
	previous := s.live.Values()
	if _, err := webui.SaveSettings(s.Server, r, s.live, values); err != nil {
		s.Fail(w, r, tlsSettingsPath, err)
		return
	}
	if webui.Checking(r) {
		return
	}
	if err := s.Audit(ctx, s.store.Q(), r, action, details); err != nil {
		s.Logger.Error("audit failed", "error", err)
	}
	err := s.applier.Sync(ctx)
	if errors.Is(err, tlscert.ErrListen) && values.Proxy.Listen != previous.Proxy.Listen {
		// Squid can not use the new address: return to the one it ran with,
		// so that the clients are not left without a proxy.
		current := s.live.Values()
		current.Proxy.Listen = previous.Proxy.Listen
		back := s.live.Save(current, s.Catalog.Languages())
		if back == nil {
			back = s.applier.Sync(ctx)
		}
		if back != nil {
			s.Logger.Error("return to the previous proxy address failed", "listen", previous.Proxy.Listen, "error", back)
		}
		if auditErr := s.Audit(ctx, s.store.Q(), r, action, details+module.AuditFailed+err.Error()); auditErr != nil {
			s.Logger.Error("audit failed", "error", auditErr)
		}
	}
	if err != nil {
		s.Fail(w, r, tlsSettingsPath, err)
		return
	}
	webui.Redirect(w, r, tlsSettingsPath, "saved")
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
	status, err := s.certs.CachedOrFetch(r.Context(), certCacheAge, s.Now())
	if err != nil {
		s.ServerError(w, r, err)
		return
	}
	certificate := status.Mode(mode).Cert
	if certificate == nil {
		http.NotFound(w, r)
		return
	}
	name := "patchgate-ca"
	if strings.HasSuffix(r.URL.Path, ".crt") {
		der, err := cert.FirstCertificateDER(certificate.PEM)
		if err != nil {
			s.ServerError(w, r, err)
			return
		}
		w.Header().Set("Content-Type", "application/pkix-cert")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.crt"`)
		if _, err := w.Write(der); err != nil {
			s.Logger.Warn("sending the CA certificate failed", "error", err)
		}
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.pem"`)
	if _, err := io.WriteString(w, certificate.PEM); err != nil {
		s.Logger.Warn("sending the CA certificate failed", "error", err)
	}
}

// handlePort adds a port, changes its protocol and note, or removes it.
func (s *Server) handlePort(w http.ResponseWriter, r *http.Request) {
	port, err := parsePort(webui.EntryValue(r, "port"))
	if err != nil {
		s.Fail(w, r, portsPage, err)
		return
	}
	entry := store.Port{Port: port, Protocol: r.PostFormValue("protocol")}
	remove := webui.Removes(r)
	if !remove {
		if !rule.ValidProtocol(entry.Protocol) {
			s.Fail(w, r, portsPage, rule.ErrInvalidOverride)
			return
		}
		if entry.Note, err = validate.Text(r.PostFormValue("note"), maxNoteLength); err != nil {
			s.Fail(w, r, portsPage, err)
			return
		}
	}
	ctx := r.Context()
	added := !remove && r.PostFormValue("change") == ""
	if webui.Checking(r) {
		var err error
		if added {
			err = portIsNew(ctx, s.store.Q(), port)
		}
		if err := webui.Checked(r, err); err != nil {
			s.Fail(w, r, portsPage, err)
		}
		return
	}
	if remove {
		err = s.change(r, "port.delete", func(ctx context.Context, q store.Queries) (string, error) {
			return fmt.Sprintf("port=%d", port), q.DeletePort(ctx, port)
		})
	} else {
		err = s.change(r, "port.put", func(ctx context.Context, q store.Queries) (string, error) {
			if added {
				if err := portIsNew(ctx, q, port); err != nil {
					return "", err
				}
			}
			return fmt.Sprintf("port=%d protocol=%s", port, entry.Protocol), q.PutPort(ctx, entry)
		})
	}
	s.Answer(w, r, portsPage, err, "saved")
}

// portIsNew refuses to add a port that is in the table: its protocol and
// note would be replaced.
func portIsNew(ctx context.Context, q store.Queries, port int) error {
	ports, err := q.ListPorts(ctx)
	if err == nil && slices.ContainsFunc(ports, func(p store.Port) bool { return p.Port == port }) {
		err = store.ErrConflict
	}
	return err
}

func parsePort(value string) (int, error) {
	value = strings.TrimSpace(value)
	port, err := strconv.Atoi(value)
	if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != value {
		return 0, errPort
	}
	return port, nil
}

// handleTLSException adds or removes a destination that is never decrypted.
func (s *Server) handleTLSException(w http.ResponseWriter, r *http.Request) {
	kind, err := rule.ParseKind(webui.EntryValue(r, "type"))
	if err != nil || !kind.IsDomainKind() {
		s.Fail(w, r, tlsSettingsPath, rule.ErrUnknownKind)
		return
	}
	value, err := rule.Normalize(kind, webui.EntryValue(r, "value"))
	if err != nil {
		s.Fail(w, r, tlsSettingsPath, err)
		return
	}
	note, err := validate.Text(r.PostFormValue("note"), maxNoteLength)
	if err != nil {
		s.Fail(w, r, tlsSettingsPath, err)
		return
	}
	ctx := r.Context()
	exceptions, err := s.store.Q().ListTLSExceptions(ctx)
	if err != nil {
		s.Fail(w, r, tlsSettingsPath, err)
		return
	}
	at := slices.IndexFunc(exceptions, func(e store.TLSException) bool { return e.Kind == kind && e.Value == value })
	remove := webui.Removes(r)
	switch {
	case remove && at < 0:
		s.Fail(w, r, tlsSettingsPath, store.ErrNotFound)
		return
	case !remove && at >= 0:
		s.Fail(w, r, tlsSettingsPath, store.ErrConflict)
		return
	}
	if webui.Checking(r) {
		_ = webui.Checked(r, nil)
		return
	}
	action := "tls.exception.add"
	if remove {
		action = "tls.exception.delete"
	}
	err = s.change(r, action, func(ctx context.Context, q store.Queries) (string, error) {
		details := fmt.Sprintf("%s %s", kind, value)
		if remove {
			return details, q.DeleteTLSException(ctx, exceptions[at].ID)
		}
		_, err := q.AddTLSException(ctx, kind, value, note, webui.CurrentUser(r).Username, s.Now())
		return details, err
	})
	s.Answer(w, r, tlsSettingsPath, err, "saved")
}

// handleGroupTLS sets whether a group decrypts TLS connections. The form
// field "tls" is "on" when checked.
func (s *Server) handleGroupTLS(w http.ResponseWriter, r *http.Request, id int64) {
	on := r.PostFormValue("tls") == "on"
	err := s.change(r, "group.tls", func(ctx context.Context, q store.Queries) (string, error) {
		return fmt.Sprintf("group=%d on=%t", id, on), q.SetGroupTLSBump(ctx, id, on)
	})
	s.Answer(w, r, webui.BackTo(r, webui.GroupPath(id)), err, "saved")
}

// handlePresetTLSMode sets how connections to the destinations of a list
// are handled: inherit, bump (always decrypt) or splice (never decrypt).
func (s *Server) handlePresetTLSMode(w http.ResponseWriter, r *http.Request, id int64) {
	s.setTLSMode(w, r, "preset", id, presetPath(id), store.Queries.SetPresetTLSMode)
}

// handleClientTLSMode sets the TLS mode of a host: inherit, bump or splice.
func (s *Server) handleClientTLSMode(w http.ResponseWriter, r *http.Request, id int64) {
	s.setTLSMode(w, r, "client", id, webui.ClientPath(id), store.Queries.SetClientTLSMode)
}

// setTLSMode reads the TLS mode of a form for a list or a host and stores it
// with set.
func (s *Server) setTLSMode(w http.ResponseWriter, r *http.Request, kind string, id int64, page string,
	set func(q store.Queries, ctx context.Context, id int64, mode store.TLSMode) error) {
	mode, valid := store.ParseTLSMode(r.PostFormValue("mode"))
	err := store.ErrInvalidTLSMode
	if valid {
		err = s.change(r, kind+".tls", func(ctx context.Context, q store.Queries) (string, error) {
			return fmt.Sprintf("%s=%d mode=%s", kind, id, mode), set(q, ctx, id, mode)
		})
	}
	s.Answer(w, r, webui.BackTo(r, page), err, "saved")
}
