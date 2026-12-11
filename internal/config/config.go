// Package config loads and validates the YAML configuration file. Every
// operational value of patchGate is configurable; Defaults documents the
// values used when a key is omitted.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/validate"
)

var (
	confFileNamePattern = regexp.MustCompile(`^[a-z0-9_-]+\.conf$`)
	realmPattern        = regexp.MustCompile(`^[A-Za-z0-9 ._-]{1,64}$`)
	portNamePattern     = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)
	serviceNamePattern  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)
	sizePattern         = regexp.MustCompile(`^[1-9][0-9]{0,5}MB$`)
)

// Config is the complete runtime configuration.
type Config struct {
	Product  Product                 `yaml:"product"`
	HTTP     HTTP                    `yaml:"http"`
	Database Database                `yaml:"database"`
	Squid    Squid                   `yaml:"squid"`
	Logs     Logs                    `yaml:"logs"`
	Stats    Stats                   `yaml:"stats"`
	TLS      TLSInspection           `yaml:"tls_inspection"`
	Ports    Ports                   `yaml:"ports"`
	DNS      DNS                     `yaml:"dns"`
	Mail     Mail                    `yaml:"mail"`
	Rules    Rules                   `yaml:"rules"`
	Clients  Clients                 `yaml:"clients"`
	UI       UI                      `yaml:"ui"`
	Auth     Auth                    `yaml:"auth"`
	Presets  Presets                 `yaml:"presets"`
	Sandbox  Sandbox                 `yaml:"sandbox"`
	Modules  map[string]ModuleConfig `yaml:"modules"`
	// SettingsFile holds the values that can be changed in the web
	// interface (see package settings). Its directory must be writable by
	// the service user.
	SettingsFile string `yaml:"settings_file"`
	// Path is the file the configuration was loaded from.
	Path string `yaml:"-"`
}

// Product contains branding values shown in the web interface.
type Product struct {
	Name     string `yaml:"name"`
	LogoPath string `yaml:"logo_path"`
	Footer   string `yaml:"footer"`
}

// HTTP configures the web server.
type HTTP struct {
	// Listen is the address of the web interface: a port ("8443", all
	// interfaces) or ip:port. Initial value; afterwards it is changed in
	// the web interface (settings file).
	Listen string `yaml:"listen"`
	// TLS serves the web interface over HTTPS. Plain HTTP is only allowed
	// on a loopback address, behind a reverse proxy on the same system.
	TLS bool `yaml:"tls"`
	// CertFile and KeyFile are the certificate of the web interface. When
	// both are missing, a self-signed certificate is created at start.
	CertFile          string        `yaml:"cert_file"`
	KeyFile           string        `yaml:"key_file"`
	TrustedProxies    []string      `yaml:"trusted_proxies"`
	ReadHeaderTimeout time.Duration `yaml:"read_header_timeout"`
	ReadTimeout       time.Duration `yaml:"read_timeout"`
	WriteTimeout      time.Duration `yaml:"write_timeout"`
	IdleTimeout       time.Duration `yaml:"idle_timeout"`
	ShutdownTimeout   time.Duration `yaml:"shutdown_timeout"`
	MaxBodyBytes      int64         `yaml:"max_body_bytes"`
	MaxImportBytes    int64         `yaml:"max_import_bytes"`
	MaxEventStreams   int           `yaml:"max_event_streams"`
	EventHeartbeat    time.Duration `yaml:"event_heartbeat"`
}

// Database configures the SQLite database.
type Database struct {
	Path        string        `yaml:"path"`
	BusyTimeout time.Duration `yaml:"busy_timeout"`
	// BackupDir holds the nightly backups. It is a directory of its own,
	// so that the backup of an installation by install.sh does not
	// include them.
	BackupDir string `yaml:"backup_dir"`
}

// Squid configures paths and commands of the Squid installation.
type Squid struct {
	Binary         string        `yaml:"binary"`
	MainConfig     string        `yaml:"main_config"`
	Doas           string        `yaml:"doas"`
	AccessLog      string        `yaml:"access_log"`
	ConfDir        string        `yaml:"conf_dir"`
	ConfFileName   string        `yaml:"conf_file_name"`
	WhitelistDir   string        `yaml:"whitelist_dir"`
	CommandTimeout time.Duration `yaml:"command_timeout"`
	// Listen is the proxy port ("3128" or "192.0.2.10:3128") that
	// patchGate writes as http_port. Initial value; afterwards it is
	// changed in the web interface (settings file).
	Listen string `yaml:"listen"`
	// ShutdownLifetime is how long Squid waits for open connections when it
	// is stopped (shutdown_lifetime). It bounds the duration of the restart
	// after a change of the proxy port or the TLS certificate mode.
	ShutdownLifetime time.Duration `yaml:"shutdown_lifetime"`
}

// Logs configures access log ingestion and retention.
type Logs struct {
	PollInterval           time.Duration `yaml:"poll_interval"`
	BatchSize              int           `yaml:"batch_size"`
	BatchInterval          time.Duration `yaml:"batch_interval"`
	MaxLineBytes           int           `yaml:"max_line_bytes"`
	ReadExistingOnFirstRun bool          `yaml:"read_existing_on_first_run"`
	RetentionDays          int           `yaml:"retention_days"`
	RetentionInterval      time.Duration `yaml:"retention_interval"`
}

// Stats configures the dashboard statistics.
type Stats struct {
	RetentionDays     int             `yaml:"retention_days"`
	RetentionInterval time.Duration   `yaml:"retention_interval"`
	Ranges            []time.Duration `yaml:"ranges"`
	TopN              int             `yaml:"top_n"`
}

// TLS certificate modes: where the CA certificate Squid signs with comes
// from.
const (
	TLSModeManual  = "manual"   // files placed by the administrator (cert_file, key_file)
	TLSModeCSR     = "csr"      // key and CSR created here, signed by the customer's PKI
	TLSModeLocalCA = "local_ca" // own root CA created in the web interface
)

// TLSModes lists the certificate modes.
var TLSModes = []string{TLSModeManual, TLSModeCSR, TLSModeLocalCA}

// ValidTLSMode reports whether mode is a known certificate mode.
func ValidTLSMode(mode string) bool {
	for _, known := range TLSModes {
		if mode == known {
			return true
		}
	}
	return false
}

// TLSInspection configures SSL-Bump. Enabled and Mode are initial values;
// afterwards they are changed in the web interface (settings file). TLS
// inspection takes effect only when it is enabled and the certificate of
// the selected mode is usable; otherwise patchGate writes no ssl_bump
// directives and every TLS connection is passed through.
type TLSInspection struct {
	Enabled bool   `yaml:"enabled"`
	Mode    string `yaml:"mode"`
	// PortName is the name= option of the http_port with ssl-bump. CONNECTs
	// that are only allowed because they will be decrypted (https URL
	// rules) are accepted on this port only.
	PortName string `yaml:"port_name"`
	// CertFile is the CA certificate Squid signs with (tls-cert= of the
	// http_port). It may contain the private key as well.
	CertFile string `yaml:"cert_file"`
	// KeyFile is the private key (tls-key=); empty when CertFile holds it.
	// CertFile and KeyFile are the files of the manual mode.
	KeyFile string `yaml:"key_file"`
	// Dir holds the files of the modes managed in the web interface, in
	// the subdirectories csr/ and local_ca/.
	Dir string `yaml:"dir"`
	// Helper is the patchGate binary that doas runs as root for the
	// certificate functions of the web interface.
	Helper string `yaml:"helper"`
	// SquidUser owns the key file.
	SquidUser string `yaml:"squid_user"`
	// CertDB, CertDBSize and Certgen describe Squid's cache of generated
	// host certificates, which is emptied after a CA change.
	CertDB          string `yaml:"cert_db"`
	CertDBSize      string `yaml:"cert_db_size"`
	Certgen         string `yaml:"certgen"`
	CertgenChildren int    `yaml:"certgen_children"`
	// CertMemCacheSize is dynamic_cert_mem_cache_size of the http_port.
	CertMemCacheSize string `yaml:"cert_mem_cache_size"`
	// CABundle is the file Squid checks the certificates of the real
	// servers against (tls_outgoing_options cafile=).
	CABundle string `yaml:"ca_bundle"`
	// Rcctl and SquidService restart Squid after a CA change.
	Rcctl        string `yaml:"rcctl"`
	SquidService string `yaml:"squid_service"`
	// StatusInterval is how often the certificates are checked, so that TLS
	// inspection stops when the certificate of the selected mode expires.
	StatusInterval time.Duration `yaml:"status_interval"`
}

// ModeFiles returns certificate and key file of a certificate mode. The key
// file is empty when the certificate file holds the key (manual mode only).
func (t TLSInspection) ModeFiles(mode string) (certFile, keyFile string) {
	switch mode {
	case TLSModeCSR, TLSModeLocalCA:
		dir := filepath.ToSlash(filepath.Join(t.Dir, mode))
		return dir + "/ca.pem", dir + "/ca.key"
	default:
		return t.CertFile, t.KeyFile
	}
}

// PortSeed is one entry of the initial port table.
type PortSeed struct {
	Port     int    `yaml:"port"`
	Protocol string `yaml:"protocol"`
	Note     string `yaml:"note"`
}

// Ports configures the initial content of the port table. It is written
// once into the database; afterwards the table is maintained in the UI.
type Ports struct {
	Seed []PortSeed `yaml:"seed"`
}

// DNS configures reverse lookups of client addresses.
type DNS struct {
	Resolver    string        `yaml:"resolver"`
	Timeout     time.Duration `yaml:"timeout"`
	MinTTL      time.Duration `yaml:"min_ttl"`
	MaxTTL      time.Duration `yaml:"max_ttl"`
	NegativeTTL time.Duration `yaml:"negative_ttl"`
	QueueSize   int           `yaml:"queue_size"`
}

// Mail configures the delivery of notification e-mails through a local
// mail server.
type Mail struct {
	SMTP    string        `yaml:"smtp"` // ip:port, without authentication or TLS
	Timeout time.Duration `yaml:"timeout"`
	// CheckInterval is how often the daily summary checks whether it is
	// due or must be sent again after an error.
	CheckInterval time.Duration `yaml:"check_interval"`
}

// Rules configures temporary rules.
type Rules struct {
	ExpiryCheckInterval time.Duration   `yaml:"expiry_check_interval"`
	TTLChoices          []time.Duration `yaml:"ttl_choices"`
	DefaultTTL          time.Duration   `yaml:"default_ttl"`
	MaxCustomTTL        time.Duration   `yaml:"max_custom_ttl"`
}

// Clients configures client handling.
type Clients struct {
	AutoCreate bool `yaml:"auto_create"`
}

// UI configures presentation.
type UI struct {
	DefaultLanguage string `yaml:"default_language"`
	LocalesDir      string `yaml:"locales_dir"`
	Timezone        string `yaml:"timezone"`
	PageSize        int    `yaml:"page_size"`
	LiveRows        int    `yaml:"live_rows"`
}

// Auth configures authentication.
type Auth struct {
	Realm               string        `yaml:"realm"`
	BcryptCost          int           `yaml:"bcrypt_cost"`
	MinPasswordLength   int           `yaml:"min_password_length"`
	CacheTTL            time.Duration `yaml:"cache_ttl"`
	FailureDelay        time.Duration `yaml:"failure_delay"`
	MaxConcurrentChecks int           `yaml:"max_concurrent_checks"`
}

// Presets configures the initial preset seed.
type Presets struct {
	SeedFile string `yaml:"seed_file"`
}

// Sandbox configures pledge(2) and unveil(2) on OpenBSD.
type Sandbox struct {
	Enabled bool `yaml:"enabled"`
}

// ModuleConfig enables a compiled-in module and carries its settings.
type ModuleConfig struct {
	Enabled  bool      `yaml:"enabled"`
	Settings yaml.Node `yaml:"settings"`
}

// Defaults returns the configuration used for omitted keys.
func Defaults() Config {
	return Config{
		Product: Product{Name: "patchGate"},
		HTTP: HTTP{
			Listen:            "8443",
			TLS:               true,
			CertFile:          "/var/db/patchgate/webui.crt",
			KeyFile:           "/var/db/patchgate/webui.key",
			TrustedProxies:    []string{"127.0.0.1"},
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      60 * time.Second,
			IdleTimeout:       120 * time.Second,
			ShutdownTimeout:   10 * time.Second,
			MaxBodyBytes:      1 << 20,
			MaxImportBytes:    5 << 20,
			MaxEventStreams:   32,
			EventHeartbeat:    25 * time.Second,
		},
		Database: Database{Path: "/var/db/patchgate/patchgate.db", BusyTimeout: 5 * time.Second, BackupDir: "/var/db/patchgate-backups"},
		Squid: Squid{
			Binary:           "/usr/local/sbin/squid",
			Doas:             "/usr/bin/doas",
			AccessLog:        "/var/squid/logs/access.log",
			ConfDir:          "/etc/squid/conf.d",
			ConfFileName:     "patchgate.conf",
			WhitelistDir:     "/etc/squid/whitelists",
			CommandTimeout:   30 * time.Second,
			Listen:           "3128",
			ShutdownLifetime: 3 * time.Second,
		},
		Logs: Logs{
			PollInterval:      time.Second,
			BatchSize:         500,
			BatchInterval:     time.Second,
			MaxLineBytes:      64 << 10,
			RetentionDays:     30,
			RetentionInterval: time.Hour,
		},
		Stats: Stats{
			RetentionDays:     365,
			RetentionInterval: time.Hour,
			Ranges:            []time.Duration{24 * time.Hour, 7 * 24 * time.Hour, 30 * 24 * time.Hour},
			TopN:              10,
		},
		TLS: TLSInspection{
			Mode:             TLSModeManual,
			PortName:         "sg_bump",
			CertFile:         "/etc/squid/ssl/proxy-ca.pem",
			Dir:              "/etc/squid/ssl",
			Helper:           "/usr/local/bin/patchgate",
			SquidUser:        "_squid",
			CertDB:           "/var/squid/ssl_db",
			CertDBSize:       "16MB",
			Certgen:          "/usr/local/libexec/squid/security_file_certgen",
			CertgenChildren:  5,
			CertMemCacheSize: "16MB",
			CABundle:         "/etc/ssl/cert.pem",
			Rcctl:            "/usr/sbin/rcctl",
			SquidService:     "squid",
			StatusInterval:   time.Hour,
		},
		Ports: Ports{Seed: []PortSeed{
			{Port: 80, Protocol: rule.ProtocolHTTP},
			{Port: 443, Protocol: rule.ProtocolHTTPS},
			{Port: 21, Protocol: rule.ProtocolFTP},
		}},
		DNS: DNS{
			Resolver:    "127.0.0.1:53",
			Timeout:     2 * time.Second,
			MinTTL:      5 * time.Minute,
			MaxTTL:      24 * time.Hour,
			NegativeTTL: 15 * time.Minute,
			QueueSize:   1024,
		},
		Mail: Mail{
			SMTP:          "127.0.0.1:25",
			Timeout:       30 * time.Second,
			CheckInterval: 5 * time.Minute,
		},
		Rules: Rules{
			ExpiryCheckInterval: 30 * time.Second,
			TTLChoices:          []time.Duration{time.Hour, 24 * time.Hour, 7 * 24 * time.Hour},
			MaxCustomTTL:        365 * 24 * time.Hour,
		},
		Clients: Clients{AutoCreate: true},
		UI: UI{
			DefaultLanguage: "de",
			LocalesDir:      "",
			Timezone:        "Local",
			PageSize:        100,
			LiveRows:        200,
		},
		Auth: Auth{
			Realm:               "patchGate",
			BcryptCost:          12,
			MinPasswordLength:   12,
			CacheTTL:            5 * time.Minute,
			FailureDelay:        time.Second,
			MaxConcurrentChecks: 4,
		},
		Sandbox:      Sandbox{Enabled: true},
		SettingsFile: "/etc/patchgate/settings/settings.yaml",
	}
}

// Load reads path, applies it on top of Defaults and validates the result.
// Unknown keys are rejected to surface typos early.
func Load(path string) (Config, error) {
	cfg := Defaults()
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config: %w", err)
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		return Config{}, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, fmt.Errorf("config %s: %w", path, err)
	}
	if cfg.Path, err = filepath.Abs(path); err != nil {
		return Config{}, fmt.Errorf("config path: %w", err)
	}
	cfg.Path = filepath.ToSlash(cfg.Path)
	return cfg, nil
}

// Validate checks all values for consistency.
func (c Config) Validate() error {
	checks := []func() error{
		c.validatePaths,
		c.validateDurations,
		c.validateLimits,
		c.validateNetwork,
	}
	for _, check := range checks {
		if err := check(); err != nil {
			return err
		}
	}
	if _, err := validate.Name(c.Product.Name); err != nil {
		return fmt.Errorf("product.name: %w", err)
	}
	if !realmPattern.MatchString(c.Auth.Realm) {
		return errors.New("auth.realm must match [A-Za-z0-9 ._-]{1,64}")
	}
	if _, err := validate.Text(c.Product.Footer, 200); err != nil {
		return fmt.Errorf("product.footer: %w", err)
	}
	if c.Auth.BcryptCost < 10 || c.Auth.BcryptCost > 31 {
		return errors.New("auth.bcrypt_cost must be between 10 and 31")
	}
	if c.Auth.MinPasswordLength < 8 {
		return errors.New("auth.min_password_length must be at least 8")
	}
	return nil
}

// ConfFilePath returns the full path of the generated Squid include file.
func (c Config) ConfFilePath() string {
	return filepath.ToSlash(filepath.Join(c.Squid.ConfDir, c.Squid.ConfFileName))
}

// CheckEnvironment verifies that the directories the service needs exist on
// this system. The sandbox can only expose paths whose directories exist,
// so a missing directory would otherwise surface as an unveil error.
func (c Config) CheckEnvironment() error {
	dirs := []struct{ key, path string }{
		{"database.path (directory)", filepath.Dir(c.Database.Path)},
		{"squid.access_log (directory)", filepath.Dir(c.Squid.AccessLog)},
		{"squid.conf_dir", c.Squid.ConfDir},
		{"squid.whitelist_dir", c.Squid.WhitelistDir},
		{"settings_file (directory)", filepath.Dir(c.SettingsFile)},
	}
	var errs []error
	for _, dir := range dirs {
		info, err := os.Stat(dir.path)
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("%s: %w", dir.key, err))
		case !info.IsDir():
			errs = append(errs, fmt.Errorf("%s: %s is not a directory", dir.key, dir.path))
		}
	}
	return errors.Join(errs...)
}

func (c Config) validatePaths() error {
	paths := map[string]string{
		"database.path":            c.Database.Path,
		"database.backup_dir":      c.Database.BackupDir,
		"squid.binary":             c.Squid.Binary,
		"squid.doas":               c.Squid.Doas,
		"squid.access_log":         c.Squid.AccessLog,
		"squid.conf_dir":           c.Squid.ConfDir,
		"squid.whitelist_dir":      c.Squid.WhitelistDir,
		"settings_file":            c.SettingsFile,
		"http.cert_file":           c.HTTP.CertFile,
		"http.key_file":            c.HTTP.KeyFile,
		"tls_inspection.cert_file": c.TLS.CertFile,
		"tls_inspection.dir":       c.TLS.Dir,
		"tls_inspection.ca_bundle": c.TLS.CABundle,
		"tls_inspection.helper":    c.TLS.Helper,
		"tls_inspection.cert_db":   c.TLS.CertDB,
		"tls_inspection.certgen":   c.TLS.Certgen,
		"tls_inspection.rcctl":     c.TLS.Rcctl,
	}
	optional := map[string]string{
		"product.logo_path":       c.Product.LogoPath,
		"ui.locales_dir":          c.UI.LocalesDir,
		"presets.seed_file":       c.Presets.SeedFile,
		"squid.main_config":       c.Squid.MainConfig,
		"tls_inspection.key_file": c.TLS.KeyFile,
	}
	for key, value := range optional {
		if value != "" {
			paths[key] = value
		}
	}
	for key, value := range paths {
		if err := validate.AbsolutePath(value); err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
	}
	if !serviceNamePattern.MatchString(c.TLS.SquidUser) || !serviceNamePattern.MatchString(c.TLS.SquidService) {
		return errors.New("tls_inspection.squid_user and squid_service must match [A-Za-z0-9_-]{1,32}")
	}
	if !sizePattern.MatchString(c.TLS.CertDBSize) || !sizePattern.MatchString(c.TLS.CertMemCacheSize) {
		return errors.New("tls_inspection.cert_db_size and cert_mem_cache_size must be a number with MB, e.g. 16MB")
	}
	if !ValidTLSMode(c.TLS.Mode) {
		return errors.New("tls_inspection.mode must be manual, csr or local_ca")
	}
	if !confFileNamePattern.MatchString(c.Squid.ConfFileName) {
		return errors.New("squid.conf_file_name must match [a-z0-9_-]+.conf")
	}
	return nil
}

func (c Config) validateDurations() error {
	positive := map[string]time.Duration{
		"http.read_header_timeout":       c.HTTP.ReadHeaderTimeout,
		"http.read_timeout":              c.HTTP.ReadTimeout,
		"http.write_timeout":             c.HTTP.WriteTimeout,
		"http.idle_timeout":              c.HTTP.IdleTimeout,
		"http.shutdown_timeout":          c.HTTP.ShutdownTimeout,
		"http.event_heartbeat":           c.HTTP.EventHeartbeat,
		"database.busy_timeout":          c.Database.BusyTimeout,
		"squid.command_timeout":          c.Squid.CommandTimeout,
		"logs.poll_interval":             c.Logs.PollInterval,
		"logs.batch_interval":            c.Logs.BatchInterval,
		"logs.retention_interval":        c.Logs.RetentionInterval,
		"stats.retention_interval":       c.Stats.RetentionInterval,
		"dns.timeout":                    c.DNS.Timeout,
		"dns.min_ttl":                    c.DNS.MinTTL,
		"dns.max_ttl":                    c.DNS.MaxTTL,
		"dns.negative_ttl":               c.DNS.NegativeTTL,
		"mail.timeout":                   c.Mail.Timeout,
		"mail.check_interval":            c.Mail.CheckInterval,
		"rules.expiry_check_interval":    c.Rules.ExpiryCheckInterval,
		"tls_inspection.status_interval": c.TLS.StatusInterval,
		"rules.max_custom_ttl":           c.Rules.MaxCustomTTL,
		"auth.cache_ttl":                 c.Auth.CacheTTL,
	}
	for key, value := range positive {
		if value <= 0 {
			return fmt.Errorf("%s must be positive", key)
		}
	}
	if c.DNS.MinTTL > c.DNS.MaxTTL {
		return errors.New("dns.min_ttl must not exceed dns.max_ttl")
	}
	if c.Auth.FailureDelay < 0 {
		return errors.New("auth.failure_delay must not be negative")
	}
	if lifetime := c.Squid.ShutdownLifetime; lifetime < time.Second || lifetime > 10*time.Minute || lifetime%time.Second != 0 {
		return errors.New("squid.shutdown_lifetime must be whole seconds between 1s and 10m")
	}
	defaultListed := c.Rules.DefaultTTL == 0
	for _, choice := range c.Rules.TTLChoices {
		if choice <= 0 || choice > c.Rules.MaxCustomTTL || choice%time.Second != 0 {
			return errors.New("rules.ttl_choices must be whole seconds, positive and not exceed rules.max_custom_ttl")
		}
		defaultListed = defaultListed || choice == c.Rules.DefaultTTL
	}
	if !defaultListed {
		return errors.New("rules.default_ttl must be 0 (permanent) or one of rules.ttl_choices")
	}
	if len(c.Stats.Ranges) == 0 {
		return errors.New("stats.ranges must not be empty")
	}
	for _, statsRange := range c.Stats.Ranges {
		if statsRange <= 0 || statsRange%time.Hour != 0 || statsRange > time.Duration(c.Stats.RetentionDays)*24*time.Hour {
			return errors.New("stats.ranges must be whole hours, positive and not exceed stats.retention_days")
		}
	}
	if _, err := time.LoadLocation(c.UI.Timezone); err != nil {
		return fmt.Errorf("ui.timezone: %w", err)
	}
	return nil
}

func (c Config) validateLimits() error {
	positive := map[string]int64{
		"http.max_body_bytes":        c.HTTP.MaxBodyBytes,
		"http.max_import_bytes":      c.HTTP.MaxImportBytes,
		"http.max_event_streams":     int64(c.HTTP.MaxEventStreams),
		"logs.batch_size":            int64(c.Logs.BatchSize),
		"logs.max_line_bytes":        int64(c.Logs.MaxLineBytes),
		"logs.retention_days":        int64(c.Logs.RetentionDays),
		"stats.retention_days":       int64(c.Stats.RetentionDays),
		"stats.top_n":                int64(c.Stats.TopN),
		"dns.queue_size":             int64(c.DNS.QueueSize),
		"ui.page_size":               int64(c.UI.PageSize),
		"ui.live_rows":               int64(c.UI.LiveRows),
		"auth.max_concurrent_checks": int64(c.Auth.MaxConcurrentChecks),
	}
	for key, value := range positive {
		if value <= 0 {
			return fmt.Errorf("%s must be positive", key)
		}
	}
	if c.Stats.TopN > 100 {
		return errors.New("stats.top_n must not exceed 100")
	}
	if !portNamePattern.MatchString(c.TLS.PortName) {
		return errors.New("tls_inspection.port_name must match [A-Za-z0-9_-]{1,32}")
	}
	if c.TLS.CertgenChildren < 1 || c.TLS.CertgenChildren > 32 {
		return errors.New("tls_inspection.certgen_children must be between 1 and 32")
	}
	seen := map[int]bool{}
	for _, seed := range c.Ports.Seed {
		if seed.Port < 1 || seed.Port > 65535 || seen[seed.Port] || !rule.ValidProtocol(seed.Protocol) {
			return errors.New("ports.seed: every port must be unique, 1-65535, with protocol http, https, ftp or tunnel")
		}
		if _, err := validate.Text(seed.Note, 200); err != nil {
			return fmt.Errorf("ports.seed note: %w", err)
		}
		seen[seed.Port] = true
	}
	return nil
}

func (c Config) validateNetwork() error {
	if err := ValidateWebListen(c.HTTP.Listen, c.HTTP.TLS); err != nil {
		return fmt.Errorf("http.listen: %w", err)
	}
	if err := ValidateProxyListen(c.Squid.Listen, false); err != nil {
		return fmt.Errorf("squid.listen: %w", err)
	}
	if _, err := netip.ParseAddrPort(c.DNS.Resolver); err != nil {
		return fmt.Errorf("dns.resolver must be ip:port: %w", err)
	}
	if _, err := netip.ParseAddrPort(c.Mail.SMTP); err != nil {
		return fmt.Errorf("mail.smtp must be ip:port: %w", err)
	}
	for _, proxy := range c.HTTP.TrustedProxies {
		if _, err := netip.ParseAddr(proxy); err != nil {
			return fmt.Errorf("http.trusted_proxies: %w", err)
		}
	}
	return nil
}

// ValidateWebListen checks the address of the web interface: a port or
// ip:port. Without TLS only a loopback address is allowed, because the
// browser sends the credentials with every request.
func ValidateWebListen(listen string, tls bool) error {
	if port, err := strconv.Atoi(listen); err == nil {
		if port < 1 || port > 65535 {
			return errors.New("port must be between 1 and 65535")
		}
		if !tls {
			return errors.New("without TLS only a loopback address (127.0.0.1:port) is allowed")
		}
		return nil
	}
	addrPort, err := netip.ParseAddrPort(listen)
	if err != nil {
		return errors.New("must be a port or ip:port")
	}
	if addrPort.Port() == 0 || addrPort.Addr().Zone() != "" {
		return errors.New("must be a port or ip:port")
	}
	if !tls && !addrPort.Addr().IsLoopback() {
		return errors.New("without TLS only a loopback address (127.0.0.1:port) is allowed")
	}
	return nil
}

// ListenAddress turns a listen value ("8443" or ip:port) into an address
// for net.Listen.
func ListenAddress(listen string) string {
	if _, err := strconv.Atoi(listen); err == nil {
		return ":" + listen
	}
	return listen
}

// ValidateProxyListen checks the proxy port: a port number or ip:port. With
// TLS inspection an address is required: with a bare port Squid on OpenBSD
// listens on [::] and 0.0.0.0 separately, and the copied IPv4 port asks
// clients for a certificate (see squid.conf.example).
func ValidateProxyListen(listen string, tlsInspection bool) error {
	if port, err := strconv.Atoi(listen); err == nil {
		if port < 1 || port > 65535 {
			return errors.New("port must be between 1 and 65535")
		}
		if tlsInspection {
			return errors.New("TLS inspection needs an address (ip:port), not just a port")
		}
		return nil
	}
	addrPort, err := netip.ParseAddrPort(listen)
	if err != nil {
		return errors.New("must be a port or ip:port")
	}
	if addrPort.Port() == 0 || addrPort.Addr().IsUnspecified() || addrPort.Addr().Zone() != "" {
		return errors.New("must be a port or ip:port with a concrete address")
	}
	return nil
}
