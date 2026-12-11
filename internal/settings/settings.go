// Package settings holds the values that can be changed in the web
// interface. They live in their own YAML file (settings_file in
// config.yaml), which the service may write; config.yaml itself stays
// read-only for the service.
//
// On the first start the file is created from the values in config.yaml.
// From then on the settings file wins for these keys. The file accepts only
// the keys listed in File, so the web interface can never change paths,
// the sandbox or other system values.
package settings

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/fromix-de/patchgate/internal/config"
)

// ErrChangedOnDisk is returned by Save when the file was edited by hand
// since it was loaded.
var ErrChangedOnDisk = errors.New("settings file was changed on disk")

// Values are the settings that can be changed at runtime.
type Values struct {
	Product   ProductValues
	UI        UIValues
	Rules     RuleValues
	Clients   ClientValues
	Retention RetentionValues
	Auth      AuthValues
	Anomalies Anomalies
	TLS       TLSValues
	Proxy     ProxyValues
	Web       WebValues
	DNS       DNSValues
	Notify    NotifyValues
	Backup    BackupValues
}

// DNSValues configure the reverse lookups of client addresses.
type DNSValues struct {
	Resolver string // ip:port of the DNS server
}

// WebValues configure the address of the web interface.
type WebValues struct {
	Listen string
}

// TLSValues are the switch and the certificate mode of TLS inspection.
type TLSValues struct {
	Enabled bool
	Mode    string
}

// ProxyValues configure the proxy port Squid listens on.
type ProxyValues struct {
	Listen string
}

// ProductValues are branding values. The product name is set in
// config.yaml only.
type ProductValues struct {
	Footer string
}

// UIValues are presentation values.
type UIValues struct {
	DefaultLanguage string
	Timezone        string
	PageSize        int
	LiveRows        int
}

// RuleValues configure lifetimes of rules.
type RuleValues struct {
	TTLChoices   []time.Duration
	DefaultTTL   time.Duration
	MaxCustomTTL time.Duration
}

// ClientValues configure host handling.
type ClientValues struct {
	AutoCreate bool
}

// RetentionValues configure how long data is kept.
type RetentionValues struct {
	LogDays   int
	StatsDays int
}

// AuthValues configure passwords.
type AuthValues struct {
	MinPasswordLength int
}

// Anomalies configure the indicators on the overview. Every indicator
// compares a host with its own past.
type Anomalies struct {
	CountIgnored bool              `yaml:"count_ignored"`
	BlockSpike   BlockSpike        `yaml:"block_spike"`
	FanOut       FanOut            `yaml:"fan_out"`
	IPTargets    Threshold         `yaml:"ip_destinations"`
	UnusualHour  UnusualHour       `yaml:"unusual_hour"`
	DeniedPorts  Threshold         `yaml:"denied_ports"`
	SilentHosts  SilentHosts       `yaml:"silent_hosts"`
	Certificate  CertificateExpiry `yaml:"certificate"`
}

// BlockSpike flags hosts with far more blocks in the last 24 hours than on
// an average day before.
type BlockSpike struct {
	Enabled      bool    `yaml:"enabled"`
	Factor       float64 `yaml:"factor"`
	BaselineDays int     `yaml:"baseline_days"`
	MinBlocks    int     `yaml:"min_blocks"`
}

// FanOut flags hosts that were denied for many different destinations in
// one hour.
type FanOut struct {
	Enabled      bool `yaml:"enabled"`
	Destinations int  `yaml:"destinations"`
}

// Threshold is an indicator with a minimum number of requests in 24 hours.
type Threshold struct {
	Enabled     bool `yaml:"enabled"`
	MinRequests int  `yaml:"min_requests"`
}

// UnusualHour flags activity in an hour of the day in which the host was
// never active during the baseline.
type UnusualHour struct {
	Enabled      bool `yaml:"enabled"`
	MinRequests  int  `yaml:"min_requests"`
	BaselineDays int  `yaml:"baseline_days"`
}

// SilentHosts flags hosts in a group that sent no request for some days.
type SilentHosts struct {
	Enabled bool `yaml:"enabled"`
	Days    int  `yaml:"days"`
}

// CertificateExpiry warns before the TLS inspection certificate expires.
type CertificateExpiry struct {
	WarnDays int `yaml:"warn_days"`
}

// DefaultAnomalies are the indicator settings of a new installation.
func DefaultAnomalies() Anomalies {
	return Anomalies{
		CountIgnored: true,
		BlockSpike:   BlockSpike{Enabled: true, Factor: 5, BaselineDays: 7, MinBlocks: 20},
		FanOut:       FanOut{Enabled: true, Destinations: 20},
		IPTargets:    Threshold{Enabled: true, MinRequests: 1},
		UnusualHour:  UnusualHour{Enabled: true, MinRequests: 10, BaselineDays: 30},
		DeniedPorts:  Threshold{Enabled: true, MinRequests: 1},
		SilentHosts:  SilentHosts{Enabled: true, Days: 7},
		Certificate:  CertificateExpiry{WarnDays: 30},
	}
}

// FromConfig takes the values from config.yaml.
func FromConfig(cfg config.Config) Values {
	return Values{
		Product:   ProductValues{Footer: cfg.Product.Footer},
		UI:        UIValues{DefaultLanguage: cfg.UI.DefaultLanguage, Timezone: cfg.UI.Timezone, PageSize: cfg.UI.PageSize, LiveRows: cfg.UI.LiveRows},
		Rules:     RuleValues{TTLChoices: append([]time.Duration(nil), cfg.Rules.TTLChoices...), DefaultTTL: cfg.Rules.DefaultTTL, MaxCustomTTL: cfg.Rules.MaxCustomTTL},
		Clients:   ClientValues{AutoCreate: cfg.Clients.AutoCreate},
		Retention: RetentionValues{LogDays: cfg.Logs.RetentionDays, StatsDays: cfg.Stats.RetentionDays},
		Auth:      AuthValues{MinPasswordLength: cfg.Auth.MinPasswordLength},
		Anomalies: DefaultAnomalies(),
		TLS:       TLSValues{Enabled: cfg.TLS.Enabled, Mode: cfg.TLS.Mode},
		Proxy:     ProxyValues{Listen: cfg.Squid.Listen},
		Web:       WebValues{Listen: cfg.HTTP.Listen},
		DNS:       DNSValues{Resolver: cfg.DNS.Resolver},
		Notify:    DefaultNotify(),
		Backup:    DefaultBackup(),
	}
}

// ApplyTo writes the values into cfg.
func (v Values) ApplyTo(cfg *config.Config) {
	cfg.Product.Footer = v.Product.Footer
	cfg.UI.DefaultLanguage, cfg.UI.Timezone = v.UI.DefaultLanguage, v.UI.Timezone
	cfg.UI.PageSize, cfg.UI.LiveRows = v.UI.PageSize, v.UI.LiveRows
	cfg.Rules.TTLChoices = append([]time.Duration(nil), v.Rules.TTLChoices...)
	cfg.Rules.DefaultTTL, cfg.Rules.MaxCustomTTL = v.Rules.DefaultTTL, v.Rules.MaxCustomTTL
	cfg.Clients.AutoCreate = v.Clients.AutoCreate
	cfg.Logs.RetentionDays, cfg.Stats.RetentionDays = v.Retention.LogDays, v.Retention.StatsDays
	cfg.Auth.MinPasswordLength = v.Auth.MinPasswordLength
	cfg.TLS.Enabled, cfg.TLS.Mode = v.TLS.Enabled, v.TLS.Mode
	cfg.Squid.Listen = v.Proxy.Listen
	cfg.HTTP.Listen = v.Web.Listen
	cfg.DNS.Resolver = v.DNS.Resolver
}

// Validate checks the values together with the rest of the configuration.
// languages lists the available interface languages; nil skips that check.
func (v Values) Validate(base config.Config, languages []string) error {
	merged := base
	// The file's own path was checked when config.yaml was loaded.
	merged.SettingsFile = "/settings.yaml"
	v.ApplyTo(&merged)
	if err := merged.Validate(); err != nil {
		return err
	}
	if languages != nil && !contains(languages, v.UI.DefaultLanguage) {
		return fmt.Errorf("ui.default_language: %q is not available", v.UI.DefaultLanguage)
	}
	if err := v.Anomalies.Validate(); err != nil {
		return err
	}
	if err := v.Notify.Validate(); err != nil {
		return err
	}
	return v.Backup.Validate()
}

func contains(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

// Validate checks the indicator settings.
func (a Anomalies) Validate() error {
	checks := []struct {
		key      string
		value    int
		min, max int
	}{
		{"anomalies.block_spike.baseline_days", a.BlockSpike.BaselineDays, 1, 90},
		{"anomalies.block_spike.min_blocks", a.BlockSpike.MinBlocks, 1, 1_000_000},
		{"anomalies.fan_out.destinations", a.FanOut.Destinations, 1, 100_000},
		{"anomalies.ip_destinations.min_requests", a.IPTargets.MinRequests, 1, 1_000_000},
		{"anomalies.unusual_hour.min_requests", a.UnusualHour.MinRequests, 1, 1_000_000},
		{"anomalies.unusual_hour.baseline_days", a.UnusualHour.BaselineDays, 1, 90},
		{"anomalies.denied_ports.min_requests", a.DeniedPorts.MinRequests, 1, 1_000_000},
		{"anomalies.silent_hosts.days", a.SilentHosts.Days, 1, 365},
		{"anomalies.certificate.warn_days", a.Certificate.WarnDays, 1, 365},
	}
	for _, check := range checks {
		if check.value < check.min || check.value > check.max {
			return fmt.Errorf("%s must be between %d and %d", check.key, check.min, check.max)
		}
	}
	if a.BlockSpike.Factor < 1 || a.BlockSpike.Factor > 1000 {
		return errors.New("anomalies.block_spike.factor must be between 1 and 1000")
	}
	return nil
}

// file is the YAML layout of the settings file. Durations are written as
// strings ("24h") so that the file stays readable.
type file struct {
	Product struct {
		// Name is accepted in files written by earlier versions and
		// ignored; the product name comes from config.yaml.
		Name   string `yaml:"name,omitempty"`
		Footer string `yaml:"footer"`
	} `yaml:"product"`
	UI struct {
		DefaultLanguage string `yaml:"default_language"`
		Timezone        string `yaml:"timezone"`
		PageSize        int    `yaml:"page_size"`
		LiveRows        int    `yaml:"live_rows"`
	} `yaml:"ui"`
	Rules struct {
		TTLChoices   []string `yaml:"ttl_choices"`
		DefaultTTL   string   `yaml:"default_ttl"`
		MaxCustomTTL string   `yaml:"max_custom_ttl"`
	} `yaml:"rules"`
	Clients struct {
		AutoCreate bool `yaml:"auto_create"`
	} `yaml:"clients"`
	Logs struct {
		RetentionDays int `yaml:"retention_days"`
	} `yaml:"logs"`
	Stats struct {
		RetentionDays int `yaml:"retention_days"`
	} `yaml:"stats"`
	Auth struct {
		MinPasswordLength int `yaml:"min_password_length"`
	} `yaml:"auth"`
	Anomalies     Anomalies `yaml:"anomalies"`
	TLSInspection struct {
		Enabled bool   `yaml:"enabled"`
		Mode    string `yaml:"mode"`
	} `yaml:"tls_inspection"`
	Squid struct {
		Listen string `yaml:"listen"`
	} `yaml:"squid"`
	HTTP struct {
		Listen string `yaml:"listen"`
	} `yaml:"http"`
	DNS struct {
		Resolver string `yaml:"resolver"`
	} `yaml:"dns"`
	Notify NotifyValues `yaml:"notifications"`
	Backup BackupValues `yaml:"backup"`
}

const header = `# patchGate settings, written by the web interface (Settings).
# Only the keys below are allowed here; all other values stay in config.yaml.
# Edits by hand are possible; restart patchGate afterwards.
`

func (v Values) toFile() file {
	var f file
	f.Product.Footer = v.Product.Footer
	f.UI.DefaultLanguage, f.UI.Timezone, f.UI.PageSize, f.UI.LiveRows = v.UI.DefaultLanguage, v.UI.Timezone, v.UI.PageSize, v.UI.LiveRows
	for _, choice := range v.Rules.TTLChoices {
		f.Rules.TTLChoices = append(f.Rules.TTLChoices, FormatDuration(choice))
	}
	f.Rules.DefaultTTL, f.Rules.MaxCustomTTL = FormatDuration(v.Rules.DefaultTTL), FormatDuration(v.Rules.MaxCustomTTL)
	f.Clients.AutoCreate = v.Clients.AutoCreate
	f.Logs.RetentionDays, f.Stats.RetentionDays = v.Retention.LogDays, v.Retention.StatsDays
	f.Auth.MinPasswordLength = v.Auth.MinPasswordLength
	f.Anomalies = v.Anomalies
	f.TLSInspection.Enabled, f.TLSInspection.Mode = v.TLS.Enabled, v.TLS.Mode
	f.Squid.Listen = v.Proxy.Listen
	f.HTTP.Listen = v.Web.Listen
	f.DNS.Resolver = v.DNS.Resolver
	f.Notify = v.Notify
	f.Backup = v.Backup
	return f
}

func (f file) values() (Values, error) {
	v := Values{
		Product:   ProductValues{Footer: f.Product.Footer},
		UI:        UIValues{DefaultLanguage: f.UI.DefaultLanguage, Timezone: f.UI.Timezone, PageSize: f.UI.PageSize, LiveRows: f.UI.LiveRows},
		Clients:   ClientValues{AutoCreate: f.Clients.AutoCreate},
		Retention: RetentionValues{LogDays: f.Logs.RetentionDays, StatsDays: f.Stats.RetentionDays},
		Auth:      AuthValues{MinPasswordLength: f.Auth.MinPasswordLength},
		Anomalies: f.Anomalies,
		TLS:       TLSValues{Enabled: f.TLSInspection.Enabled, Mode: f.TLSInspection.Mode},
		Proxy:     ProxyValues{Listen: f.Squid.Listen},
		Web:       WebValues{Listen: f.HTTP.Listen},
		DNS:       DNSValues{Resolver: f.DNS.Resolver},
		Notify:    f.Notify,
		Backup:    f.Backup,
	}
	var err error
	for _, text := range f.Rules.TTLChoices {
		choice, parseErr := time.ParseDuration(text)
		if parseErr != nil {
			return Values{}, fmt.Errorf("rules.ttl_choices: %w", parseErr)
		}
		v.Rules.TTLChoices = append(v.Rules.TTLChoices, choice)
	}
	if v.Rules.DefaultTTL, err = time.ParseDuration(f.Rules.DefaultTTL); err != nil {
		return Values{}, fmt.Errorf("rules.default_ttl: %w", err)
	}
	if v.Rules.MaxCustomTTL, err = time.ParseDuration(f.Rules.MaxCustomTTL); err != nil {
		return Values{}, fmt.Errorf("rules.max_custom_ttl: %w", err)
	}
	return v, nil
}

// FormatDuration writes a duration without trailing zero units ("24h",
// "90m", "0s").
func FormatDuration(d time.Duration) string {
	text := d.String()
	if strings.HasSuffix(text, "m0s") {
		text = strings.TrimSuffix(text, "0s")
	}
	if strings.HasSuffix(text, "h0m") {
		text = strings.TrimSuffix(text, "0m")
	}
	return text
}

// Encode returns the file content for v.
func Encode(v Values) ([]byte, error) {
	var buffer bytes.Buffer
	buffer.WriteString(header)
	encoder := yaml.NewEncoder(&buffer)
	encoder.SetIndent(2)
	if err := encoder.Encode(v.toFile()); err != nil {
		return nil, err
	}
	if err := encoder.Close(); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

// Decode reads file content. Missing keys keep the values of defaults;
// unknown keys are rejected.
func Decode(data []byte, defaults Values) (Values, error) {
	f := defaults.toFile()
	f.Rules.TTLChoices = nil
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&f); err != nil && !errors.Is(err, io.EOF) {
		return Values{}, err
	}
	if f.Rules.TTLChoices == nil {
		for _, choice := range defaults.Rules.TTLChoices {
			f.Rules.TTLChoices = append(f.Rules.TTLChoices, FormatDuration(choice))
		}
	}
	return f.values()
}

// Live holds the current values and the file they are stored in. It is
// safe for concurrent use.
type Live struct {
	path string
	base config.Config

	mu       sync.RWMutex
	values   Values
	config   config.Config
	location *time.Location
	hash     [sha256.Size]byte
}

// Load reads the settings file of cfg. When it does not exist yet it is
// created from the values in cfg. The returned Live yields cfg with the
// settings applied.
func Load(cfg config.Config) (*Live, bool, error) {
	live := &Live{path: cfg.SettingsFile, base: cfg}
	data, err := os.ReadFile(cfg.SettingsFile)
	created := false
	var values Values
	switch {
	case errors.Is(err, fs.ErrNotExist):
		values = FromConfig(cfg)
		if data, err = Encode(values); err != nil {
			return nil, false, err
		}
		if err := writeAtomic(cfg.SettingsFile, data); err != nil {
			return nil, false, fmt.Errorf("create settings file: %w", err)
		}
		created = true
	case err != nil:
		return nil, false, fmt.Errorf("read settings file: %w", err)
	default:
		if values, err = Decode(data, FromConfig(cfg)); err != nil {
			return nil, false, fmt.Errorf("settings file %s: %w", cfg.SettingsFile, err)
		}
	}
	if err := values.Validate(cfg, nil); err != nil {
		return nil, false, fmt.Errorf("settings file %s: %w", cfg.SettingsFile, err)
	}
	if err := live.set(values, sha256.Sum256(data)); err != nil {
		return nil, false, err
	}
	return live, created, nil
}

// Peek returns cfg with the values of an existing settings file applied,
// without creating the file. Command line tools use it, so that a tool run
// as root never creates the file with the wrong owner.
func Peek(cfg config.Config) (config.Config, error) {
	data, err := os.ReadFile(cfg.SettingsFile)
	if errors.Is(err, fs.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		return config.Config{}, fmt.Errorf("read settings file: %w", err)
	}
	values, err := Decode(data, FromConfig(cfg))
	if err != nil {
		return config.Config{}, fmt.Errorf("settings file %s: %w", cfg.SettingsFile, err)
	}
	values.ApplyTo(&cfg)
	return cfg, nil
}

// NewLive returns a Live without a file, for tests and tools.
func NewLive(cfg config.Config, values Values) (*Live, error) {
	live := &Live{base: cfg}
	return live, live.set(values, [sha256.Size]byte{})
}

func (l *Live) set(values Values, hash [sha256.Size]byte) error {
	merged := l.base
	values.ApplyTo(&merged)
	location, err := time.LoadLocation(values.UI.Timezone)
	if err != nil {
		return fmt.Errorf("ui.timezone: %w", err)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.values, l.config, l.location, l.hash = values, merged, location, hash
	return nil
}

// Values returns the current values.
func (l *Live) Values() Values {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.values
}

// Config returns config.yaml with the current settings applied.
func (l *Live) Config() config.Config {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.config
}

// Location returns the configured time zone.
func (l *Live) Location() *time.Location {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.location
}

// Path returns the settings file.
func (l *Live) Path() string { return l.path }

// Base returns config.yaml without the settings.
func (l *Live) Base() config.Config { return l.base }

// Save validates values, writes them to the file and makes them current.
// It refuses to overwrite a file that was edited since it was loaded.
func (l *Live) Save(values Values, languages []string) error {
	if err := values.Validate(l.base, languages); err != nil {
		return err
	}
	data, err := Encode(values)
	if err != nil {
		return err
	}
	l.mu.RLock()
	expected := l.hash
	l.mu.RUnlock()
	if l.path != "" {
		current, err := os.ReadFile(l.path)
		if err != nil {
			return fmt.Errorf("read settings file: %w", err)
		}
		if sha256.Sum256(current) != expected {
			return ErrChangedOnDisk
		}
		if err := writeAtomic(l.path, data); err != nil {
			return fmt.Errorf("write settings file: %w", err)
		}
	}
	return l.set(values, sha256.Sum256(data))
}

// Content returns the current file content.
func (l *Live) Content() ([]byte, error) {
	if l.path == "" {
		return Encode(l.Values())
	}
	return os.ReadFile(l.path)
}

// writeAtomic replaces path via a temporary file in the same directory.
func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	temp, err := os.CreateTemp(dir, ".settings-*.yaml")
	if err != nil {
		return err
	}
	name := temp.Name()
	cleanup := func(err error) error {
		return errors.Join(err, os.Remove(name))
	}
	if _, err := temp.Write(data); err != nil {
		return cleanup(errors.Join(err, temp.Close()))
	}
	if err := temp.Chmod(0o640); err != nil {
		return cleanup(errors.Join(err, temp.Close()))
	}
	if err := temp.Sync(); err != nil {
		return cleanup(errors.Join(err, temp.Close()))
	}
	if err := temp.Close(); err != nil {
		return cleanup(err)
	}
	if err := os.Rename(name, path); err != nil {
		return cleanup(err)
	}
	return nil
}
