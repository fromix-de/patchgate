package tlscert

import "github.com/fromix-de/patchgate/internal/config"

// Switch are the values of the web interface that TLS inspection depends
// on.
type Switch struct {
	Enabled bool   // the switch
	Mode    string // the selected certificate mode
	Listen  string // the proxy port
}

// State is the effective state of TLS inspection.
type State struct {
	Switch
	Known    bool       // the helper has reported a certificate status
	Cert     ModeStatus // the certificate of the selected mode
	ListenOK bool       // the proxy port has an address, as ssl-bump needs
	Active   bool       // TLS inspection is in effect
}

// Gate decides whether TLS inspection is in effect: the switch is on, the
// certificate of the selected mode is usable and the proxy port has an
// address. It uses the status the helper reported last and never calls the
// helper itself.
type Gate struct {
	client   *Client
	settings func() Switch
}

// NewGate returns a Gate that reads the switch from settings.
func NewGate(client *Client, settings func() Switch) *Gate {
	return &Gate{client: client, settings: settings}
}

// State returns the current state.
func (g *Gate) State() State {
	state := State{Switch: g.settings()}
	state.ListenOK = config.ValidateProxyListen(state.Listen, true) == nil
	if g.client == nil {
		return state
	}
	status, known := g.client.Cached()
	state.Known = known
	state.Cert = status.Mode(state.Mode)
	state.Active = state.Enabled && known && state.Cert.Usable() && state.ListenOK
	return state
}

// Active reports whether TLS inspection is in effect.
func (g *Gate) Active() bool {
	return g.State().Active
}
