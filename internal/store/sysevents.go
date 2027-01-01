package store

import (
	"github.com/fromix-de/libgate/firewall"
	core "github.com/fromix-de/libgate/store"
)

// System event kinds. They are also the keys of the notification events
// (notify.event.<kind>).
const (
	EventSquidConfig  = "squid_config"  // Squid rejected or did not load a configuration
	EventSquidRestart = "squid_restart" // restarting Squid failed
	EventFirewall     = firewall.Event  // the packet filter does not allow the current ports
	EventTLSInactive  = "tls_inactive"  // TLS inspection is switched on but not in effect
	EventCertHelper   = "cert_helper"   // the certificate helper did not answer
	EventCertExpiry   = "certificate"   // the TLS certificate expires soon
	EventPair         = core.EventPair  // takeover or problem of the pair
)

// Details of EventTLSInactive: why TLS inspection is not in effect.
const (
	TLSInactiveAddress     = "address"     // the proxy address has no IP address
	TLSInactiveCertificate = "certificate" // the certificate of the selected mode is not usable
)
