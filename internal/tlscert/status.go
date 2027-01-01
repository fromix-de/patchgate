// Package tlscert manages the CA certificates Squid uses for TLS
// inspection. There is one certificate per mode (see config.TLSModes):
// placed by hand, installed from a CSR, or a local root CA.
//
// The private key must never be readable by the web interface. Everything
// that touches it runs in the certificate helper (see package certhelper),
// which the web interface calls through Client.
package tlscert

import (
	"time"

	"github.com/fromix-de/libgate/cert"
)

// ModeStatus describes the certificate of one mode.
type ModeStatus struct {
	CertFile string            `json:"cert_file"`
	KeyFile  string            `json:"key_file"`
	Found    bool              `json:"found"`
	Problem  string            `json:"problem,omitempty"` // why nothing usable was found
	Cert     *cert.Certificate `json:"cert,omitempty"`
	Checks   []cert.Check      `json:"checks,omitempty"`
}

// Status is what the helper reports about the certificates.
type Status struct {
	Modes   map[string]ModeStatus `json:"modes"`
	Pending *cert.Pending         `json:"pending,omitempty"` // open CSR of the csr mode
	// PortLines are http_port and https_port lines in Squid's main
	// configuration. patchGate writes the proxy port itself; such lines
	// would collide with it.
	PortLines []string `json:"port_lines,omitempty"`
	// CertDBMissing reports that Squid's cache of generated host
	// certificates does not exist, as on a system restored from a backup.
	// Squid does not start without it while TLS inspection is in effect.
	CertDBMissing bool      `json:"cert_db_missing,omitempty"`
	CheckedAt     time.Time `json:"checked_at"`
}

// Mode returns the status of one certificate mode.
func (s Status) Mode(mode string) ModeStatus {
	return s.Modes[mode]
}

// Usable reports whether a certificate was found and every required check
// passed.
func (s ModeStatus) Usable() bool {
	if !s.Found || s.Cert == nil {
		return false
	}
	for _, check := range s.Checks {
		if check.Required && !check.OK {
			return false
		}
	}
	return true
}

// ExpiresWithin reports whether the certificate expires before now+d.
func (s ModeStatus) ExpiresWithin(now time.Time, d time.Duration) bool {
	return s.Cert != nil && s.Cert.NotAfter.Before(now.Add(d))
}
