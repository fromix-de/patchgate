// Package settings holds the values of patchGate that can be changed in the
// web interface: those of every product (see the libgate package settings)
// and those of Squid. The file accepts only the keys listed in file, so the
// web interface can never change paths, the sandbox or other system values.
package settings

import (
	"slices"

	core "github.com/fromix-de/libgate/settings"
	"github.com/fromix-de/libgate/validate"
	"github.com/fromix-de/patchgate/internal/config"
)

// NotifyEvents are the events of the daily summary. The anomaly keys match
// the indicators of package anomaly, the system keys the event kinds of
// package store.
var NotifyEvents = []string{
	core.EventNewHosts,
	"block_spike", "fan_out", "ip_destinations", "unusual_hour", "denied_ports", "silent_hosts",
	"certificate", "squid_config", "squid_restart", "firewall_ports", "tls_inactive", "cert_helper", "backup",
	"update", "system", "log_host", "pair",
}

// Values are the settings that can be changed at runtime.
type Values struct {
	core.Values
	Anomalies Anomalies
	TLS       TLSValues
	Proxy     ProxyValues
}

// TLSValues are the switch and the certificate mode of TLS inspection.
type TLSValues struct {
	Enabled bool
	Mode    string
}

// ProxyValues configure the proxy port Squid listens on and the parent
// proxy it forwards to.
type ProxyValues struct {
	Listen string
	Parent config.ParentProxy
	// AccessLogSyslog sends the access log to syslogd as well.
	AccessLogSyslog bool
	// ErrorPage is what the error pages for the clients say.
	ErrorPage config.ErrorPage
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
			return validate.Field(check.key, validate.RuleRange, check.min, check.max)
		}
	}
	if !(a.BlockSpike.Factor >= 1 && a.BlockSpike.Factor <= 1000) { // also refuses NaN
		return validate.Field("anomalies.block_spike.factor", validate.RuleRange, 1, 1000)
	}
	return nil
}

// FromConfig takes the values from config.yaml.
func FromConfig(cfg config.Config) Values {
	return Values{
		Values:    core.FromConfig(cfg.Base, NotifyEvents),
		Anomalies: DefaultAnomalies(),
		TLS:       TLSValues{Enabled: cfg.TLS.Enabled, Mode: cfg.TLS.Mode},
		Proxy:     ProxyValues{Listen: cfg.Squid.Listen, Parent: cfg.Squid.Parent, AccessLogSyslog: cfg.Squid.AccessLogSyslog, ErrorPage: cfg.Squid.ErrorPage},
	}
}

// WithCommon returns v with other common values.
func (v Values) WithCommon(common core.Values) Values {
	v.Values = common
	return v
}

// ApplyTo writes the values into cfg.
func (v Values) ApplyTo(cfg *config.Config) {
	v.Values.ApplyTo(&cfg.Base)
	cfg.TLS.Enabled, cfg.TLS.Mode = v.TLS.Enabled, v.TLS.Mode
	cfg.Squid.Listen = v.Proxy.Listen
	cfg.Squid.Parent = v.Proxy.Parent
	cfg.Squid.AccessLogSyslog = v.Proxy.AccessLogSyslog
	cfg.Squid.ErrorPage = v.Proxy.ErrorPage
}

// WithLocal returns v with those values of node that belong to one node only
// and are not shared by the nodes of a pair: the addresses it listens on and
// where it stands.
func (v Values) WithLocal(node Values) Values {
	v.Values = v.Values.WithLocal(node.Values)
	v.Proxy.Listen = node.Proxy.Listen
	return v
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
	if language := v.Proxy.ErrorPage.Language; language != "" && languages != nil && !slices.Contains(languages, language) {
		return validate.Field("squid.error_page.language", validate.RuleOneOf, language)
	}
	if err := v.Anomalies.Validate(); err != nil {
		return err
	}
	return v.Values.Validate(languages, NotifyEvents)
}

// file is the YAML layout of the settings file.
type file struct {
	core.GeneralSections `yaml:",inline"`
	Anomalies            Anomalies `yaml:"anomalies"`
	TLSInspection        struct {
		Enabled bool   `yaml:"enabled"`
		Mode    string `yaml:"mode"`
	} `yaml:"tls_inspection"`
	Squid struct {
		Listen          string             `yaml:"listen"`
		Parent          config.ParentProxy `yaml:"parent"`
		AccessLogSyslog bool               `yaml:"access_log_syslog"`
		ErrorPage       config.ErrorPage   `yaml:"error_page"`
	} `yaml:"squid"`
	core.ServiceSections `yaml:",inline"`
}

func (v Values) toFile() file {
	var f file
	f.GeneralSections, f.ServiceSections = v.Values.Sections()
	f.Anomalies = v.Anomalies
	f.TLSInspection.Enabled, f.TLSInspection.Mode = v.TLS.Enabled, v.TLS.Mode
	f.Squid.Listen, f.Squid.Parent, f.Squid.AccessLogSyslog = v.Proxy.Listen, v.Proxy.Parent, v.Proxy.AccessLogSyslog
	f.Squid.ErrorPage = v.Proxy.ErrorPage
	return f
}

func fromFile(f file, defaults Values) (Values, error) {
	common, err := core.FromSections(f.GeneralSections, f.ServiceSections, defaults.Values)
	return Values{
		Values:    common,
		Anomalies: f.Anomalies,
		TLS:       TLSValues{Enabled: f.TLSInspection.Enabled, Mode: f.TLSInspection.Mode},
		Proxy:     ProxyValues{Listen: f.Squid.Listen, Parent: f.Squid.Parent, AccessLogSyslog: f.Squid.AccessLogSyslog, ErrorPage: f.Squid.ErrorPage},
	}, err
}

// Live holds the current values and the file they are stored in.
type Live = core.Live[Values, config.Config]

// Format reads and writes the settings file.
var Format = core.NewFormat(config.Product.Name, FromConfig, Values.toFile, fromFile)
