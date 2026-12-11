package web

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/fromix-de/patchgate/internal/backup"
	"github.com/fromix-de/patchgate/internal/config"
	"github.com/fromix-de/patchgate/internal/notify"
	"github.com/fromix-de/patchgate/internal/settings"
	"github.com/fromix-de/patchgate/internal/squidconf"
	"github.com/fromix-de/patchgate/internal/store"
	"github.com/fromix-de/patchgate/internal/tlscert"
)

// The settings page edits the values of settings.yaml, shows the system
// values of config.yaml read-only, sets up TLS inspection, offers a backup
// download and lists the nightly backups.

var settingsTabs = []string{"general", "web", "anomalies", "notifications", "tls", "backup", "file"}

// systemValue is a read-only value from config.yaml.
type systemValue struct {
	Key   string
	Value string
}

type settingsPage struct {
	Tab    string
	Tabs   []string
	Values settings.Values
	Notice string
	// WebTLS and WebCertFile describe how the web interface is served.
	WebTLS      bool
	WebCertFile string
	TTLText     string
	Default     string
	MaxCustom   string
	Languages   []string
	Error       string
	Path        string
	Content     string
	System      []systemValue
	TLSMode     string
	CertModes   []certModeView
	Pending     *tlscert.Pending
	CertError   string
	// TLSSetup is the state of TLS inspection with its setup steps (tls tab).
	TLSSetup tlsPage
	KeyTypes []string
	Validity []int
	Now      time.Time
	// Notifications tab.
	NotifySubject string
	NotifyBody    string
	Recipients    string
	DefaultSender string
	SMTP          string
	NotifyGroups  []notifyGroup
	Placeholders  []string
	Preview       *notify.Message
	TestSent      bool
	TestError     string
	// Exclusions are the hosts taken out of an indicator (anomalies tab).
	Exclusions []store.AnomalyReaction
	// WebCert is the certificate of the web interface (web tab); nil when
	// the web interface is served over plain HTTP.
	WebCert *webCertView
	// Backup tab: the nightly backups, the error of the last one and an
	// error reading the directory.
	BackupDir       string
	BackupFiles     []backup.File
	BackupError     string
	BackupListError string
	BackupKeepMax   int
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	tab := r.URL.Query().Get("tab")
	if !contains(settingsTabs, tab) {
		tab = "general"
	}
	data := s.settingsPage(tab, s.live.Values())
	if tab == "tls" {
		s.loadCertificate(r, &data)
	}
	s.renderSettings(w, r, http.StatusOK, data)
}

func (s *Server) settingsPage(tab string, values settings.Values) settingsPage {
	data := settingsPage{Tab: tab, Tabs: settingsTabs, Values: values, Languages: s.catalog.Languages(),
		Path: s.live.Path(), TLSMode: values.TLS.Mode, KeyTypes: tlscert.KeyTypes, Validity: tlscert.ValidityYears, Now: s.now(),
		WebTLS: s.cfg.HTTP.TLS, WebCertFile: s.cfg.HTTP.CertFile, BackupKeepMax: settings.MaxBackupKeep}
	var choices []string
	for _, choice := range values.Rules.TTLChoices {
		choices = append(choices, settings.FormatDuration(choice))
	}
	data.TTLText = strings.Join(choices, ", ")
	data.Default = settings.FormatDuration(values.Rules.DefaultTTL)
	data.MaxCustom = settings.FormatDuration(values.Rules.MaxCustomTTL)
	if tab == "notifications" {
		s.loadNotify(&data)
	}
	if tab == "file" {
		if content, err := s.live.Content(); err == nil {
			data.Content = string(content)
		} else {
			data.Error = err.Error()
		}
		data.System = systemValues(s.live.Base())
	}
	return data
}

// renderSettings shows the settings page. The anomalies tab also lists the
// hosts excluded from an indicator, the web tab the certificate.
func (s *Server) renderSettings(w http.ResponseWriter, r *http.Request, status int, data settingsPage) {
	if data.Tab == "web" {
		s.loadWebCertificate(r, &data)
	}
	if data.Tab == "backup" {
		s.loadBackups(r, &data)
	}
	if data.Tab == "anomalies" {
		reactions, err := s.store.Q().ListAnomalyReactions(r.Context(), s.now())
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		for _, reaction := range reactions {
			if reaction.Kind == store.ReactionExclude {
				data.Exclusions = append(data.Exclusions, reaction)
			}
		}
	}
	s.renderer.render(w, r, status, "settings", "nav.settings", data)
}

// loadCertificate reads the certificate status of all modes and the setup
// state of TLS inspection. Without a status the modes are still listed, so
// that one can be selected.
func (s *Server) loadCertificate(r *http.Request, data *settingsPage) {
	var status tlscert.Status
	var err error
	if s.certs == nil {
		data.CertError = "no certificate helper"
	} else if status, err = s.certs.Status(r.Context()); err != nil {
		data.CertError = err.Error()
	}
	data.Pending = status.Pending
	data.CertModes = s.certModeViews(status, data.TLSMode)
	data.TLSSetup = s.tlsPageData(status)
}

func contains(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

// handleSaveSettings stores the fields of one tab.
func (s *Server) handleSaveSettings(w http.ResponseWriter, r *http.Request) {
	tab := r.PathValue("tab")
	values := s.live.Values()
	var err error
	switch tab {
	case "general":
		err = errors.Join(parseGeneral(r, &values), parseApprovals(r, &values), parseRetention(r, &values))
	case "web":
		values.Web.Listen = strings.TrimSpace(r.PostFormValue("web_listen"))
		if values.Web.Listen != s.live.Values().Web.Listen {
			s.moveWebInterface(w, r, values)
			return
		}
	case "anomalies":
		err = parseAnomalies(r, &values)
	case "notifications":
		s.parseNotifications(r, &values)
		s.saveNotifications(w, r, values)
		return
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.settingsError(w, r, tab, values, err.Error())
		return
	}
	if s.saveSettings(w, r, tab, values) {
		redirect(w, r, "/settings?tab="+tab, "saved")
	}
}

// settingsError shows tab with the submitted values and message.
func (s *Server) settingsError(w http.ResponseWriter, r *http.Request, tab string, values settings.Values, message string) {
	data := s.settingsPage(tab, values)
	data.Error = message
	s.renderSettings(w, r, http.StatusBadRequest, data)
}

// saveSettings stores values and records the change. On an error it shows
// the tab again with the message and reports false.
func (s *Server) saveSettings(w http.ResponseWriter, r *http.Request, tab string, values settings.Values) bool {
	if err := s.live.Save(values, s.catalog.Languages()); err != nil {
		data := s.settingsPage(tab, values)
		if errors.Is(err, settings.ErrChangedOnDisk) {
			data = s.settingsPage(tab, s.live.Values())
			data.Error = s.renderer.translator(r).T("settings.changed_on_disk")
		} else {
			data.Error = err.Error()
		}
		s.renderSettings(w, r, http.StatusBadRequest, data)
		return false
	}
	if err := s.audit(r.Context(), s.store.Q(), r, "settings.save", "tab="+tab); err != nil {
		s.logger.Error("audit failed", "error", err)
	}
	return true
}

func formInt(r *http.Request, name string) (int, error) {
	value, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue(name)))
	if err != nil {
		return 0, fmt.Errorf("%s: %w", name, errInvalidInput)
	}
	return value, nil
}

func formBool(r *http.Request, name string) bool { return r.PostFormValue(name) == "1" }

func formDuration(r *http.Request, name string) (time.Duration, error) {
	value, err := time.ParseDuration(strings.TrimSpace(r.PostFormValue(name)))
	if err != nil {
		return 0, fmt.Errorf("%s: %w", name, errInvalidInput)
	}
	return value, nil
}

func parseGeneral(r *http.Request, values *settings.Values) error {
	values.Product.Footer = strings.TrimSpace(r.PostFormValue("product_footer"))
	values.UI.DefaultLanguage = r.PostFormValue("default_language")
	values.UI.Timezone = strings.TrimSpace(r.PostFormValue("timezone"))
	values.Clients.AutoCreate = formBool(r, "auto_create")
	values.DNS.Resolver = dnsServer(r.PostFormValue("dns_resolver"))
	var err error
	if values.UI.PageSize, err = formInt(r, "page_size"); err != nil {
		return err
	}
	if values.UI.LiveRows, err = formInt(r, "live_rows"); err != nil {
		return err
	}
	values.Auth.MinPasswordLength, err = formInt(r, "min_password_length")
	return err
}

// dnsServer completes an address without port with the DNS port 53.
func dnsServer(value string) string {
	value = strings.TrimSpace(value)
	if address, err := netip.ParseAddr(value); err == nil {
		return netip.AddrPortFrom(address, 53).String()
	}
	return value
}

func parseApprovals(r *http.Request, values *settings.Values) error {
	var choices []time.Duration
	for _, part := range strings.Split(r.PostFormValue("ttl_choices"), ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		choice, err := time.ParseDuration(part)
		if err != nil {
			return fmt.Errorf("ttl_choices: %w", errInvalidInput)
		}
		choices = append(choices, choice)
	}
	values.Rules.TTLChoices = choices
	var err error
	if values.Rules.DefaultTTL, err = formDuration(r, "default_ttl"); err != nil {
		return err
	}
	values.Rules.MaxCustomTTL, err = formDuration(r, "max_custom_ttl")
	return err
}

func parseRetention(r *http.Request, values *settings.Values) error {
	var err error
	if values.Retention.LogDays, err = formInt(r, "log_days"); err != nil {
		return err
	}
	values.Retention.StatsDays, err = formInt(r, "stats_days")
	return err
}

func parseAnomalies(r *http.Request, values *settings.Values) error {
	a := &values.Anomalies
	a.CountIgnored = formBool(r, "count_ignored")
	a.BlockSpike.Enabled = formBool(r, "block_spike")
	a.FanOut.Enabled = formBool(r, "fan_out")
	a.IPTargets.Enabled = formBool(r, "ip_destinations")
	a.UnusualHour.Enabled = formBool(r, "unusual_hour")
	a.DeniedPorts.Enabled = formBool(r, "denied_ports")
	a.SilentHosts.Enabled = formBool(r, "silent_hosts")
	factor, err := strconv.ParseFloat(strings.Replace(strings.TrimSpace(r.PostFormValue("block_spike_factor")), ",", ".", 1), 64)
	if err != nil {
		return fmt.Errorf("block_spike_factor: %w", errInvalidInput)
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
		if *field.target, err = formInt(r, field.name); err != nil {
			return err
		}
	}
	return nil
}

// systemValues lists the values that can only be changed in config.yaml.
func systemValues(cfg config.Config) []systemValue {
	return []systemValue{
		{"config", cfg.Path},
		{"settings_file", cfg.SettingsFile},
		{"http.tls", strconv.FormatBool(cfg.HTTP.TLS)},
		{"http.cert_file", cfg.HTTP.CertFile},
		{"http.key_file", cfg.HTTP.KeyFile},
		{"database.path", cfg.Database.Path},
		{"database.backup_dir", cfg.Database.BackupDir},
		{"squid.main_config", cfg.Squid.MainConfig},
		{"squid.conf_dir", cfg.Squid.ConfDir},
		{"squid.whitelist_dir", cfg.Squid.WhitelistDir},
		{"squid.access_log", cfg.Squid.AccessLog},
		{"tls_inspection.cert_file", cfg.TLS.CertFile},
		{"tls_inspection.key_file", keyFileText(cfg.TLS.KeyFile)},
		{"tls_inspection.dir", cfg.TLS.Dir},
		{"tls_inspection.cert_db", cfg.TLS.CertDB},
		{"mail.smtp", cfg.Mail.SMTP},
		{"sandbox.enabled", strconv.FormatBool(cfg.Sandbox.Enabled)},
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
		s.fail(w, r, back, errInvalidInput)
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
			err = fmt.Errorf("%w: %v", errInvalidInput, err)
			break
		}
		_, err = s.certs.CreateCSR(ctx, request)
		details = fmt.Sprintf("cn=%q key=%s", request.CommonName, request.KeyType)
	case "install":
		var upload []byte
		if upload, err = readCertificateUpload(r); err == nil {
			if _, err = s.certs.Install(ctx, upload); err == nil {
				err = s.activateCertificate(ctx, config.TLSModeCSR, wasActive)
			}
		}
	case "discard":
		_, err = s.certs.Discard(ctx)
	case "ca":
		request := tlscert.CARequest{CSRRequest: certificateRequest(r)}
		request.ValidityYears, err = formInt(r, "validity_years")
		if err == nil {
			if err = request.Validate(); err != nil {
				err = fmt.Errorf("%w: %v", errInvalidInput, err)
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
		if errors.Is(err, errInvalidInput) || errors.Is(err, settings.ErrChangedOnDisk) ||
			errors.Is(err, squidconf.ErrParse) || errors.Is(err, squidconf.ErrReconfigure) {
			s.fail(w, r, back, err)
			return
		}
		s.logger.Warn("certificate action failed", "action", action, "error", err)
		http.Redirect(w, r, withParam(back, "err", "certificate"), http.StatusSeeOther)
		return
	}
	if action != "refresh" {
		if err := s.audit(ctx, s.store.Q(), r, "certificate."+action, details); err != nil {
			s.logger.Error("audit failed", "error", err)
		}
	}
	redirect(w, r, back, "certificate_"+action)
}

// certificateRequest reads name and key type of a CSR or CA form.
func certificateRequest(r *http.Request) tlscert.CSRRequest {
	return tlscert.CSRRequest{CommonName: strings.TrimSpace(r.PostFormValue("common_name")),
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
		return errInvalidInput
	}
	values := s.live.Values()
	values.TLS.Mode = mode
	if err := s.live.Save(values, s.catalog.Languages()); err != nil {
		return err
	}
	return s.applier.Sync(ctx)
}

// readCertificateUpload returns the uploaded file or the pasted text.
func readCertificateUpload(r *http.Request) ([]byte, error) {
	if file, _, err := r.FormFile("certificate"); err == nil {
		defer file.Close()
		data, err := io.ReadAll(io.LimitReader(file, 256<<10))
		if err != nil || len(data) == 0 {
			return nil, errInvalidInput
		}
		return data, nil
	}
	text := strings.TrimSpace(r.PostFormValue("certificate_text"))
	if text == "" {
		return nil, errInvalidInput
	}
	return []byte(text + "\n"), nil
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

// handleBackup sends a backup for download: a tar.gz with a consistent
// copy of the database, config.yaml, settings.yaml and a manifest.
func (s *Server) handleBackup(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := s.now()
	snapshot, err := backup.Snapshot(ctx, s.store, now)
	if err != nil {
		s.fail(w, r, "/settings?tab=backup", err)
		return
	}
	defer os.Remove(snapshot)
	sources := backup.Sources{Snapshot: snapshot, Database: s.store.Path(), Config: s.live.Base().Path, Settings: s.live.Path()}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+backup.FileName(now.In(s.renderer.location()))+`"`)
	if err := backup.Write(w, sources, now); err != nil {
		s.logger.Error("backup failed", "error", err)
		return
	}
	if err := s.audit(ctx, s.store.Q(), r, "backup.download", ""); err != nil {
		s.logger.Error("audit failed", "error", err)
	}
}

// handleBackupSchedule stores the settings of the nightly backup.
func (s *Server) handleBackupSchedule(w http.ResponseWriter, r *http.Request) {
	values := s.live.Values()
	values.Backup.Enabled = formBool(r, "enabled")
	values.Backup.Time = strings.TrimSpace(r.PostFormValue("time"))
	keep, err := formInt(r, "keep")
	if err != nil {
		s.settingsError(w, r, "backup", values, err.Error())
		return
	}
	values.Backup.Keep = keep
	if s.saveSettings(w, r, "backup", values) {
		redirect(w, r, "/settings?tab=backup", "saved")
	}
}

// handleBackupFile sends a nightly backup for download.
func (s *Server) handleBackupFile(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	file, err := s.backups.Open(name)
	if errors.Is(err, fs.ErrNotExist) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	if err := s.audit(r.Context(), s.store.Q(), r, "backup.download", "file="+name); err != nil {
		s.logger.Error("audit failed", "error", err)
	}
	http.ServeContent(w, r, name, info.ModTime(), file)
}

// loadBackups lists the nightly backups and the error of the last one
// (backup tab).
func (s *Server) loadBackups(r *http.Request, data *settingsPage) {
	data.BackupDir = s.backups.Dir
	files, err := s.backups.List()
	if err != nil {
		data.BackupListError = err.Error()
	}
	data.BackupFiles = files
	if data.BackupError, err = s.backups.LastError(r.Context()); err != nil {
		s.logger.Error("backup status", "error", err)
	}
}
