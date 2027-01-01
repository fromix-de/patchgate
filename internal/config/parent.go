package config

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/fromix-de/libgate/netset"
	"github.com/fromix-de/libgate/validate"
	"gopkg.in/yaml.v3"
)

// DefaultParentPort is the port of a parent proxy given without one.
const DefaultParentPort = 3128

// maxDirect bounds the list of destinations reached without the parent.
const maxDirect = 500

// ParentProxy is a proxy Squid forwards every request to. An empty Address
// switches it off. Squid never falls back to direct connections, except
// for the destinations in Direct.
type ParentProxy struct {
	Address  string `yaml:"address"` // host name or IP address
	Port     int    `yaml:"port"`
	Username string `yaml:"username"` // empty without authentication
	Password string `yaml:"password"`
	// Direct lists domains (with their subdomains) and IP addresses or
	// networks that Squid reaches directly.
	Direct []string `yaml:"direct,omitempty"`
}

// Enabled reports whether Squid forwards to the parent proxy.
func (p ParentProxy) Enabled() bool { return p.Address != "" }

// Errors of ParentProxy.Validate.
var (
	ErrParentAddress  = errors.New("parent proxy: invalid host name or address")
	ErrParentPort     = errors.New("parent proxy: port must be between 1 and 65535")
	ErrParentLogin    = errors.New("parent proxy: user name and password must both be set, without spaces, quotes, #, % or backslash; the user name without a colon")
	ErrParentDirect   = errors.New("parent proxy: a direct destination is neither a domain nor an IP address or network")
	ErrParentTooLarge = errors.New("parent proxy: too many direct destinations")
	ErrParentNoAddr   = errors.New("parent proxy: port, login and direct destinations need an address")
)

// Validate checks the values; Squid writes them into its configuration,
// so they must be single tokens.
func (p ParentProxy) Validate() error {
	if !p.Enabled() {
		if p.Username != "" || p.Password != "" || len(p.Direct) > 0 {
			return ErrParentNoAddr
		}
		return nil
	}
	if host, err := validate.HostOrIPv6(p.Address); err != nil || host != p.Address {
		return ErrParentAddress
	}
	if p.Port < 1 || p.Port > 65535 {
		return ErrParentPort
	}
	if (p.Username == "") != (p.Password == "") || !loginToken(p.Username) || !loginToken(p.Password) ||
		strings.Contains(p.Username, ":") {
		return ErrParentLogin
	}
	if len(p.Direct) > maxDirect {
		return ErrParentTooLarge
	}
	for _, entry := range p.Direct {
		if _, _, err := DirectEntry(entry); err != nil {
			return err
		}
	}
	return nil
}

// loginToken accepts an empty value or visible ASCII characters without
// those that Squid's configuration or the login option could misread.
func loginToken(value string) bool {
	if len(value) > 128 {
		return false
	}
	for _, r := range value {
		if r <= ' ' || r > '~' || strings.ContainsRune(`"'#%\`, r) {
			return false
		}
	}
	return true
}

// DirectEntry classifies a direct destination: a domain, returned in
// canonical form, or an IP address or network, returned as prefix.
func DirectEntry(entry string) (domain string, network netip.Prefix, err error) {
	if prefix, err := netip.ParsePrefix(entry); err == nil && !prefix.Addr().Is4In6() {
		return "", prefix.Masked(), nil
	}
	if addr, err := netip.ParseAddr(entry); err == nil && !addr.Is4In6() && addr.Zone() == "" {
		return "", netset.Host(addr), nil
	}
	host, err := validate.Hostname(strings.TrimPrefix(entry, "."))
	if err != nil || !strings.Contains(host, ".") {
		return "", netip.Prefix{}, fmt.Errorf("%w: %q", ErrParentDirect, entry)
	}
	return host, netip.Prefix{}, nil
}

// ParseParentProxy reads the form [user:password@]host[:port] of the
// installer, with an IPv6 address in brackets. Without a port the parent listens on DefaultParentPort.
func ParseParentProxy(value string) (ParentProxy, error) {
	var p ParentProxy
	if value == "" {
		return p, nil
	}
	host := value
	if at := strings.LastIndex(value, "@"); at >= 0 {
		credentials := value[:at]
		host = value[at+1:]
		user, password, ok := strings.Cut(credentials, ":")
		if !ok {
			return p, ErrParentLogin
		}
		p.Username, p.Password = user, password
	}
	name, port, err := validate.SplitServer(host, strconv.Itoa(DefaultParentPort))
	if err != nil {
		return p, ErrParentAddress
	}
	if p.Port, err = strconv.Atoi(port); err != nil {
		return p, ErrParentPort
	}
	p.Address = name
	return p, p.Validate()
}

// ParentProxyYAML returns the lines of squid.parent for config.yaml,
// indented for the squid section, as the installation writes them.
func ParentProxyYAML(p ParentProxy) ([]byte, error) {
	var data strings.Builder
	encoder := yaml.NewEncoder(&data)
	encoder.SetIndent(2)
	if err := encoder.Encode(struct {
		Parent ParentProxy `yaml:"parent"`
	}{p}); err != nil {
		return nil, err
	}
	if err := encoder.Close(); err != nil {
		return nil, err
	}
	lines := strings.SplitAfter(strings.TrimSuffix(data.String(), "\n"), "\n")
	var out strings.Builder
	for _, line := range lines {
		out.WriteString("  " + line)
	}
	out.WriteString("\n")
	return []byte(out.String()), nil
}
