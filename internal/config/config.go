// Package config loads and validates the YAML configuration file. Every
// operational value of patchGate is configurable; Defaults documents the
// values used when a key is omitted.
package config

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"time"

	"github.com/fromix-de/libgate/config"
	"github.com/fromix-de/libgate/product"
	"github.com/fromix-de/libgate/validate"
	"github.com/fromix-de/patchgate/internal/rule"
)

// Product is the identity of patchGate.
var Product = product.Info{Name: "patchGate", Service: "patchgate"}

var (
	confFileNamePattern = regexp.MustCompile(`^[a-z0-9_-]+\.conf$`)
	portNamePattern     = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)
	serviceNamePattern  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)
	sizePattern         = regexp.MustCompile(`^[1-9][0-9]{0,5}MB$`)
)

// Config is the complete runtime configuration: the values every product
// has and those of Squid.
type Config struct {
	config.Base `yaml:",inline"`
	Squid       Squid         `yaml:"squid"`
	TLS         TLSInspection `yaml:"tls_inspection"`
	Ports       Ports         `yaml:"ports"`
}

// Squid configures paths and commands of the Squid installation.
type Squid struct {
	Binary     string `yaml:"binary"`
	MainConfig string `yaml:"main_config"`
	Doas       string `yaml:"doas"`
	AccessLog  string `yaml:"access_log"`
	// AccessLogSyslog also sends every request to syslogd (local4.info),
	// which passes it to its log host. Initial value; afterwards it is
	// changed in the web interface (settings file).
	AccessLogSyslog bool          `yaml:"access_log_syslog"`
	ConfDir         string        `yaml:"conf_dir"`
	ConfFileName    string        `yaml:"conf_file_name"`
	WhitelistDir    string        `yaml:"whitelist_dir"`
	CommandTimeout  time.Duration `yaml:"command_timeout"`
	// Listen is the proxy port ("3128" or "192.0.2.10:3128") that
	// patchGate writes as http_port. Initial value; afterwards it is
	// changed in the web interface (settings file).
	Listen string `yaml:"listen"`
	// ShutdownLifetime is how long Squid waits for open connections when it
	// is stopped (shutdown_lifetime). It bounds the duration of the restart
	// after a change of the proxy port or the TLS certificate mode.
	ShutdownLifetime time.Duration `yaml:"shutdown_lifetime"`
	// Parent is the proxy Squid forwards to. Initial value; afterwards it
	// is changed in the web interface (settings file).
	Parent ParentProxy `yaml:"parent"`
	// ErrorPage is what the error pages say about the operator. Initial
	// value; afterwards it is changed in the web interface (settings file).
	ErrorPage ErrorPage `yaml:"error_page"`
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
	return slices.Contains(TLSModes, mode)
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

// Defaults returns the configuration used for omitted keys.
func Defaults() Config {
	return Config{
		Base: config.Defaults(Product.Service, Product.Name),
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
	}
}

// Load reads path and applies it on top of Defaults.
func Load(path string) (Config, error) { return config.Load(path, Defaults()) }

// Validate checks all values for consistency.
func (c Config) Validate() error {
	checks := []func() error{
		c.Base.Validate,
		c.validatePaths,
		c.validateTLS,
		c.validatePorts,
	}
	for _, check := range checks {
		if err := check(); err != nil {
			return err
		}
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
	return errors.Join(c.Base.CheckEnvironment(), config.CheckDirectories([]config.Directory{
		{Key: "squid.access_log (directory)", Path: filepath.Dir(c.Squid.AccessLog)},
		{Key: "squid.conf_dir", Path: c.Squid.ConfDir},
		{Key: "squid.whitelist_dir", Path: c.Squid.WhitelistDir},
	}))
}

func (c Config) validatePaths() error {
	return config.CheckPaths(map[string]string{
		"squid.binary":             c.Squid.Binary,
		"squid.doas":               c.Squid.Doas,
		"squid.access_log":         c.Squid.AccessLog,
		"squid.conf_dir":           c.Squid.ConfDir,
		"squid.whitelist_dir":      c.Squid.WhitelistDir,
		"tls_inspection.cert_file": c.TLS.CertFile,
		"tls_inspection.dir":       c.TLS.Dir,
		"tls_inspection.ca_bundle": c.TLS.CABundle,
		"tls_inspection.helper":    c.TLS.Helper,
		"tls_inspection.cert_db":   c.TLS.CertDB,
		"tls_inspection.certgen":   c.TLS.Certgen,
		"tls_inspection.rcctl":     c.TLS.Rcctl,
	}, map[string]string{
		"squid.main_config":       c.Squid.MainConfig,
		"tls_inspection.key_file": c.TLS.KeyFile,
	})
}

func (c Config) validateTLS() error {
	if !serviceNamePattern.MatchString(c.TLS.SquidUser) || !serviceNamePattern.MatchString(c.TLS.SquidService) {
		return errors.New("tls_inspection.squid_user and squid_service must match [A-Za-z0-9_-]{1,32}")
	}
	if !sizePattern.MatchString(c.TLS.CertDBSize) || !sizePattern.MatchString(c.TLS.CertMemCacheSize) {
		return errors.New("tls_inspection.cert_db_size and cert_mem_cache_size must be a number with MB, e.g. 16MB")
	}
	if !ValidTLSMode(c.TLS.Mode) {
		return errors.New("tls_inspection.mode must be manual, csr or local_ca")
	}
	if c.TLS.StatusInterval <= 0 {
		return errors.New("tls_inspection.status_interval must be positive")
	}
	if !portNamePattern.MatchString(c.TLS.PortName) {
		return errors.New("tls_inspection.port_name must match [A-Za-z0-9_-]{1,32}")
	}
	if c.TLS.CertgenChildren < 1 || c.TLS.CertgenChildren > 32 {
		return errors.New("tls_inspection.certgen_children must be between 1 and 32")
	}
	return nil
}

// validatePorts checks Squid's own values and the port table.
func (c Config) validatePorts() error {
	if !confFileNamePattern.MatchString(c.Squid.ConfFileName) {
		return errors.New("squid.conf_file_name must match [a-z0-9_-]+.conf")
	}
	if c.Squid.CommandTimeout <= 0 {
		return errors.New("squid.command_timeout must be positive")
	}
	if lifetime := c.Squid.ShutdownLifetime; lifetime < time.Second || lifetime > 10*time.Minute || lifetime%time.Second != 0 {
		return errors.New("squid.shutdown_lifetime must be whole seconds between 1s and 10m")
	}
	if err := ValidateProxyListen(c.Squid.Listen, false); err != nil {
		return fmt.Errorf("squid.listen: %w", err)
	}
	if err := c.Squid.ErrorPage.Validate(); err != nil {
		return err
	}
	if err := c.Squid.Parent.Validate(); err != nil {
		return fmt.Errorf("squid.parent: %w", err)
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

// ValidateProxyListen checks the proxy port: a port number, or ip:port for
// each protocol (config.ParseListen of libgate). With TLS inspection an
// address is required: with a bare port Squid on OpenBSD listens on [::] and
// 0.0.0.0 separately, and the copied IPv4 port asks clients for a certificate
// (see squid.conf.example).
func ValidateProxyListen(listen string, tlsInspection bool) error {
	addresses, _, err := config.ParseListen(listen)
	if err != nil {
		return err
	}
	if addresses == nil && tlsInspection {
		return errors.New("TLS inspection needs an address (ip:port), not just a port")
	}
	for _, a := range addresses {
		if a.Addr().IsUnspecified() {
			return errors.New("must be a port or ip:port with a concrete address")
		}
	}
	return nil
}
