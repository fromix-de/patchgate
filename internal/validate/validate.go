// Package validate contains strict allowlist validators for every value that
// is accepted from users, log files or DNS answers. Values that pass these
// validators are safe to be written into Squid configuration files.
package validate

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Sentinel errors allow callers to map failures to user-facing messages.
var (
	ErrInvalidHostname = errors.New("invalid hostname")
	ErrInvalidWildcard = errors.New("invalid wildcard domain")
	ErrInvalidURL      = errors.New("invalid http url")
	ErrInvalidIP       = errors.New("invalid ip address")
	ErrInvalidName     = errors.New("invalid name")
	ErrInvalidUsername = errors.New("invalid username")
	ErrInvalidText     = errors.New("invalid text")
	ErrInvalidPath     = errors.New("invalid absolute path")
)

const (
	maxHostnameLength = 253
	maxURLLength      = 2048
	maxNameLength     = 64
)

var (
	labelPattern    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	urlPathPattern  = regexp.MustCompile(`^/([A-Za-z0-9\-._~!$&'()*+,;=:@/]|%[0-9A-Fa-f]{2})*$`)
	namePattern     = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N} ._&,()+:/-]*$`)
	usernamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)
	pathPattern     = regexp.MustCompile(`^/[A-Za-z0-9._/-]*$`)
)

// Hostname validates a DNS hostname or an IPv4 literal and returns it in
// canonical lower-case form. Trailing dots, wildcards and IPv6 literals are
// rejected.
func Hostname(value string) (string, error) {
	host := strings.ToLower(value)
	if host == "" || len(host) > maxHostnameLength {
		return "", ErrInvalidHostname
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if !addr.Is4() {
			return "", ErrInvalidHostname
		}
		return addr.String(), nil
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if !labelPattern.MatchString(label) {
			return "", ErrInvalidHostname
		}
	}
	if isNumeric(labels[len(labels)-1]) {
		return "", ErrInvalidHostname
	}
	return host, nil
}

// WildcardDomain validates a Squid subdomain wildcard such as ".example.com".
// At least two labels are required so that whole top level domains can not be
// opened by accident.
func WildcardDomain(value string) (string, error) {
	if !strings.HasPrefix(value, ".") {
		return "", ErrInvalidWildcard
	}
	host, err := Hostname(value[1:])
	if err != nil || !strings.Contains(host, ".") {
		return "", ErrInvalidWildcard
	}
	if _, ipErr := netip.ParseAddr(host); ipErr == nil {
		return "", ErrInvalidWildcard
	}
	return "." + host, nil
}

// HTTPURL validates an unencrypted http URL of the form
// http://host[:port]/path without query string or fragment.
func HTTPURL(value string) (string, error) {
	return webURL(value, "http://", "")
}

// WebURL validates an http or https URL without query, fragment or user
// info and returns it in canonical form (lower-case scheme and host). The
// default port 443 of https URLs is removed because Squid omits it in the
// URLs it matches.
func WebURL(value string) (string, error) {
	if strings.HasPrefix(strings.ToLower(value), "https://") {
		return webURL(value, "https://", "443")
	}
	return HTTPURL(value)
}

func webURL(value, scheme, defaultPort string) (string, error) {
	if len(value) > maxURLLength || !strings.HasPrefix(strings.ToLower(value), scheme) {
		return "", ErrInvalidURL
	}
	rest := value[len(scheme):]
	slash := strings.IndexByte(rest, '/')
	if slash < 0 {
		return "", ErrInvalidURL
	}
	authority, path := rest[:slash], rest[slash:]
	host, port, hasPort := strings.Cut(authority, ":")
	canonicalHost, err := Hostname(host)
	if err != nil {
		return "", ErrInvalidURL
	}
	if hasPort {
		if !validPort(port) {
			return "", ErrInvalidURL
		}
		if port != defaultPort {
			canonicalHost += ":" + port
		}
	}
	if !urlPathPattern.MatchString(path) {
		return "", ErrInvalidURL
	}
	return scheme + canonicalHost + path, nil
}

// IPAddress validates a single IPv4 or IPv6 address without zone and returns
// it in canonical form. IPv4-mapped IPv6 addresses are unmapped.
func IPAddress(value string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil || addr.Zone() != "" || !addr.IsValid() {
		return netip.Addr{}, ErrInvalidIP
	}
	return addr.Unmap(), nil
}

// Name validates display names of groups, presets and client aliases.
func Name(value string) (string, error) {
	name := strings.TrimSpace(value)
	if name == "" || utf8.RuneCountInString(name) > maxNameLength || !namePattern.MatchString(name) {
		return "", ErrInvalidName
	}
	return name, nil
}

// OptionalName validates a name that may be empty.
func OptionalName(value string) (string, error) {
	if strings.TrimSpace(value) == "" {
		return "", nil
	}
	return Name(value)
}

// Username validates login names.
func Username(value string) (string, error) {
	if !usernamePattern.MatchString(value) {
		return "", ErrInvalidUsername
	}
	return value, nil
}

// Text validates free text such as descriptions and notes. It must be valid
// UTF-8, must not exceed maxRunes and must not contain control characters.
func Text(value string, maxRunes int) (string, error) {
	text := strings.TrimSpace(value)
	if !utf8.ValidString(text) || utf8.RuneCountInString(text) > maxRunes {
		return "", ErrInvalidText
	}
	for _, r := range text {
		if unicode.IsControl(r) {
			return "", ErrInvalidText
		}
	}
	return text, nil
}

// AbsolutePath validates a configured file system path. Only a conservative
// character set is allowed so that paths can be embedded in Squid directives.
func AbsolutePath(value string) error {
	if !pathPattern.MatchString(value) || strings.Contains(value, "..") || strings.Contains(value, "//") {
		return fmt.Errorf("%w: %q", ErrInvalidPath, value)
	}
	return nil
}

func validPort(port string) bool {
	number, err := strconv.Atoi(port)
	return err == nil && number >= 1 && number <= 65535 && strconv.Itoa(number) == port
}

func isNumeric(value string) bool {
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
