// Package rule defines the kinds of whitelist entries and their normalisation.
package rule

import (
	"errors"
	"regexp"
	"strconv"
	"strings"

	"github.com/fromix-de/patchgate/internal/validate"
)

// Kind is the type of a whitelist entry.
type Kind string

// Supported whitelist entry kinds.
const (
	// Domain matches exactly one host (Squid dstdomain without leading dot).
	Domain Kind = "domain"
	// Wildcard matches a domain and all its subdomains (dstdomain ".example.com").
	Wildcard Kind = "wildcard"
	// URL matches exactly one http or https URL (Squid url_regex). https
	// URLs can only be checked in decrypted connections.
	URL Kind = "url"
	// Prefix matches every http or https URL that starts with the value.
	Prefix Kind = "prefix"
)

// ErrUnknownKind is returned for kinds that are not supported.
var ErrUnknownKind = errors.New("unknown rule kind")

// ErrInvalidOverride is returned for an invalid port/protocol override.
var ErrInvalidOverride = errors.New("invalid port or protocol")

// ErrInvalidTLSBump is returned when a rule asks to decrypt a destination
// that cannot be decrypted by itself: URL and prefix rules, and rules bound
// to a port with another protocol than https.
var ErrInvalidTLSBump = errors.New("only domain rules without port or with https can force tls inspection")

// Kinds lists all kinds in display order.
var Kinds = []Kind{Domain, Wildcard, URL, Prefix}

// DomainKinds lists the kinds that name destinations without a path.
var DomainKinds = []Kind{Domain, Wildcard}

// ParseKind converts a string into a Kind.
func ParseKind(value string) (Kind, error) {
	for _, kind := range Kinds {
		if string(kind) == value {
			return kind, nil
		}
	}
	return "", ErrUnknownKind
}

// Normalize validates value for the given kind and returns its canonical form.
func Normalize(kind Kind, value string) (string, error) {
	trimmed := strings.TrimSpace(value)
	switch kind {
	case Domain:
		return validate.Hostname(trimmed)
	case Wildcard:
		return validate.WildcardDomain(trimmed)
	case URL, Prefix:
		return validate.WebURL(trimmed)
	default:
		return "", ErrUnknownKind
	}
}

// IsDomainKind reports whether entries of this kind belong into a dstdomain ACL.
func (k Kind) IsDomainKind() bool {
	return k == Domain || k == Wildcard
}

// URLRegex converts a validated URL into an anchored POSIX regular
// expression for Squid's url_regex ACL. Exact URLs are anchored at both
// ends, prefixes only at the start. Host names are lower-cased by
// validation; the path is matched exactly.
func URLRegex(kind Kind, normalizedURL string) string {
	pattern := "^" + regexp.QuoteMeta(normalizedURL)
	if kind == Prefix {
		return pattern
	}
	return pattern + "$"
}

// IsHTTPS reports whether a normalized URL uses https.
func IsHTTPS(normalizedURL string) bool {
	return strings.HasPrefix(normalizedURL, "https://")
}

// URLHostPort returns host and port of a normalized URL.
func URLHostPort(normalizedURL string) (string, int) {
	scheme, rest, _ := strings.Cut(normalizedURL, "://")
	authority, _, _ := strings.Cut(rest, "/")
	host, portText, hasPort := strings.Cut(authority, ":")
	port := 80
	if scheme == "https" {
		port = 443
	}
	if hasPort {
		if number, err := strconv.Atoi(portText); err == nil {
			port = number
		}
	}
	return host, port
}

// PrefixCandidates returns the path prefixes of a URL that can be approved,
// from the shortest ("https://host/") to the directory of the resource.
// The URL may carry a query string, which is never part of a prefix.
func PrefixCandidates(rawURL string) []string {
	withoutQuery, _, _ := strings.Cut(rawURL, "?")
	withoutQuery, _, _ = strings.Cut(withoutQuery, "#")
	normalized, err := validate.WebURL(withoutQuery)
	if err != nil {
		return nil
	}
	scheme, rest, _ := strings.Cut(normalized, "://")
	authority, path, _ := strings.Cut(rest, "/")
	base := scheme + "://" + authority + "/"
	candidates := []string{base}
	segments := strings.Split(path, "/")
	for index := 0; index < len(segments)-1; index++ {
		if segments[index] == "" {
			break
		}
		candidates = append(candidates, base+strings.Join(segments[:index+1], "/")+"/")
	}
	return candidates
}

// Port protocols.
const (
	ProtocolHTTP   = "http"   // plain HTTP requests through the proxy
	ProtocolHTTPS  = "https"  // CONNECT; may be decrypted, HTTP expected inside
	ProtocolFTP    = "ftp"    // ftp:// URLs fetched by Squid
	ProtocolTunnel = "tunnel" // CONNECT; never decrypted, content not checked
)

// Protocols lists all port protocols in display order.
var Protocols = []string{ProtocolHTTP, ProtocolHTTPS, ProtocolFTP, ProtocolTunnel}

// ValidProtocol reports whether protocol is one of Protocols.
func ValidProtocol(protocol string) bool {
	for _, candidate := range Protocols {
		if candidate == protocol {
			return true
		}
	}
	return false
}

// Override binds a domain rule to one port with an expected protocol,
// independent of the global port table. The zero value means no override.
type Override struct {
	Port     int
	Protocol string
}

// IsZero reports whether no override is set.
func (o Override) IsZero() bool { return o.Port == 0 && o.Protocol == "" }

// Valid reports whether o is either empty or a complete override.
func (o Override) Valid() bool {
	return o.IsZero() || (o.Port >= 1 && o.Port <= 65535 && ValidProtocol(o.Protocol))
}

// CanForceBump reports whether a rule of kind with override may ask for its
// destination to be decrypted: domain kinds without override or with an
// https override. URL and prefix rules decrypt anyway.
func CanForceBump(kind Kind, override Override) bool {
	return kind.IsDomainKind() && (override.IsZero() || override.Protocol == ProtocolHTTPS)
}

// ParseOverride reads an optional port and protocol from form values.
// Overrides are only allowed for domain kinds.
func ParseOverride(kind Kind, portText, protocol string) (Override, error) {
	portText, protocol = strings.TrimSpace(portText), strings.TrimSpace(protocol)
	if portText == "" && protocol == "" {
		return Override{}, nil
	}
	port, err := strconv.Atoi(portText)
	override := Override{Port: port, Protocol: protocol}
	if err != nil || !kind.IsDomainKind() || override.IsZero() || !override.Valid() || strconv.Itoa(port) != portText {
		return Override{}, ErrInvalidOverride
	}
	return override, nil
}

// WildcardSuffixes returns every wildcard candidate for host, from the most
// specific (".a.b.example.com") to the least specific (".example.com").
// IPv4 literals have no wildcard candidates.
func WildcardSuffixes(host string) []string {
	labels := strings.Split(host, ".")
	var suffixes []string
	for i := 0; i < len(labels)-1; i++ {
		candidate := "." + strings.Join(labels[i:], ".")
		if _, err := validate.WildcardDomain(candidate); err == nil {
			suffixes = append(suffixes, candidate)
		}
	}
	return suffixes
}

// DefaultWildcard returns the suggested wildcard for one-click approval: the
// parent domain of host if it still has two labels, otherwise host itself.
func DefaultWildcard(host string) (string, bool) {
	suffixes := WildcardSuffixes(host)
	switch len(suffixes) {
	case 0:
		return "", false
	case 1:
		return suffixes[0], true
	default:
		return suffixes[1], true
	}
}
