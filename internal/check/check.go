// Package check answers "may this host (or this group) reach that
// destination?" for the check field of the web interface. It evaluates the
// loaded policy the way the generated Squid configuration does (see
// squidconf.Render): rules for single ports and URLs first, then the port
// table, then domain rules; for TLS the ssl_bump decision order of
// squidconf's writeTLS.
//
// The result explains the decision. It is a preview of the configuration
// that is currently applied, not a request through Squid.
package check

import (
	"errors"
	"strconv"
	"strings"

	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/store"
	"github.com/fromix-de/patchgate/internal/validate"
)

// ErrInvalidDestination is returned when the input is neither a URL nor a
// host with an optional port.
var ErrInvalidDestination = errors.New("invalid destination")

// Request kinds.
const (
	KindHTTP    = "http"    // plain HTTP request through the proxy
	KindFTP     = "ftp"     // ftp:// URL fetched by Squid
	KindHTTPS   = "https"   // https URL: CONNECT, then a request inside TLS
	KindConnect = "connect" // host and port only: CONNECT tunnel
)

// Request is a parsed destination.
type Request struct {
	Kind string
	Host string
	Port int
	// URL is the request URL as Squid's url_regex sees it (http and https
	// only), including the query string.
	URL string
}

// Display returns the destination in the form it was understood.
func (r Request) Display() string {
	if r.URL != "" {
		return r.URL
	}
	return r.Host + ":" + strconv.Itoa(r.Port)
}

// Parse reads a URL (http, https, ftp) or "host[:port]". A bare host means
// an HTTPS connection on port 443.
func Parse(input string) (Request, error) {
	value := strings.TrimSpace(input)
	if value == "" || len(value) > 2048 {
		return Request{}, ErrInvalidDestination
	}
	lower := strings.ToLower(value)
	switch {
	case strings.HasPrefix(lower, "http://"), strings.HasPrefix(lower, "https://"):
		return parseWebURL(value)
	case strings.HasPrefix(lower, "ftp://"):
		host, port, err := hostPort(strings.SplitN(value[len("ftp://"):], "/", 2)[0], 21)
		if err != nil {
			return Request{}, err
		}
		return Request{Kind: KindFTP, Host: host, Port: port}, nil
	case strings.Contains(value, "://"):
		return Request{}, ErrInvalidDestination
	}
	host, port, err := hostPort(value, 443)
	if err != nil {
		return Request{}, err
	}
	return Request{Kind: KindConnect, Host: host, Port: port}, nil
}

func parseWebURL(value string) (Request, error) {
	withoutFragment, _, _ := strings.Cut(value, "#")
	base, query, hasQuery := strings.Cut(withoutFragment, "?")
	schemeEnd := strings.Index(base, "://") + 3
	if !strings.Contains(base[schemeEnd:], "/") {
		base += "/"
	}
	normalized, err := validate.WebURL(base)
	if err != nil {
		return Request{}, ErrInvalidDestination
	}
	if hasQuery {
		if strings.ContainsAny(query, " \t\r\n") {
			return Request{}, ErrInvalidDestination
		}
		normalized += "?" + query
	}
	host, port := rule.URLHostPort(normalized)
	kind := KindHTTP
	if rule.IsHTTPS(normalized) {
		kind = KindHTTPS
	}
	return Request{Kind: kind, Host: host, Port: port, URL: normalized}, nil
}

func hostPort(value string, defaultPort int) (string, int, error) {
	hostText, portText, hasPort := strings.Cut(value, ":")
	host, err := validate.Hostname(hostText)
	if err != nil {
		return "", 0, ErrInvalidDestination
	}
	port := defaultPort
	if hasPort {
		number, err := strconv.Atoi(portText)
		if err != nil || number < 1 || number > 65535 || strconv.Itoa(number) != portText {
			return "", 0, ErrInvalidDestination
		}
		port = number
	}
	return host, port, nil
}

// Source names where a matching entry comes from.
type Source struct {
	ClientID int64 // set for a rule or assignment of a client
	GroupID  int64 // set for a rule or assignment of a group
	PresetID int64 // set when the entry belongs to a preset
}

// Match is an entry that allows the request.
type Match struct {
	Source   Source
	Kind     rule.Kind
	Value    string
	Override rule.Override
}

// TLS handling of a CONNECT.
const (
	TLSNone   = ""       // no TLS connection (http, ftp)
	TLSBump   = "bump"   // decrypted and checked
	TLSSplice = "splice" // passed through
)

// Reasons for a TLS decision or a block.
const (
	ReasonTLSDisabled    = "tls_disabled"     // TLS inspection is off in config.yaml
	ReasonTunnelRule     = "tunnel_rule"      // a rule with protocol "tunnel" matches
	ReasonURLRule        = "url_rule"         // https URL rules need decryption
	ReasonTunnelPort     = "tunnel_port"      // the port is a tunnel port
	ReasonException      = "exception"        // global "never decrypt" exception
	ReasonPresetNoBump   = "preset_no_bump"   // a "never decrypt" preset
	ReasonHostNever      = "host_never"       // the host never decrypts, the destination would
	ReasonDestination    = "destination_bump" // the destination is always decrypted
	ReasonInspectionOn   = "inspection_on"    // decryption is on for the host
	ReasonInspectionOff  = "inspection_off"   // decryption is off for the host
	ReasonPortNotAllowed = "port_not_allowed" // port/protocol not in the port table
	ReasonNoMatch        = "no_match"         // no entry allows the destination
	ReasonPathNotAllowed = "path_not_allowed" // decrypted, but the path is not allowed
)

// Result is the outcome of a check.
type Result struct {
	Request Request
	Allowed bool
	// Reason explains a block.
	Reason string
	// PortProtocol is the protocol of the port in the port table, "" if the
	// port is not listed.
	PortProtocol string
	// TLS and TLSReason describe the decision for CONNECT requests.
	TLS       string
	TLSReason string
	// Matches are the entries that allow the request.
	Matches []Match
}

// Subject is the host or group that is checked.
type Subject struct {
	// Address is the host's address; empty when a group is checked.
	Address string
	// ClientID is the host's id; 0 when the host has no rules of its own.
	ClientID int64
	// GroupIDs are the groups whose rules apply: the host's groups, or the
	// checked group.
	GroupIDs []int64
}

// entry is an entry together with its source.
type entry struct {
	match     Match
	noBump    bool // belongs to a "never decrypt" preset
	forceBump bool // the destination is always decrypted
}

// Evaluate checks request for subject. tlsEnabled is
// tls_inspection.enabled from config.yaml.
func Evaluate(policy store.Policy, subject Subject, request Request, tlsEnabled bool) Result {
	result := Result{Request: request, PortProtocol: portProtocol(policy.Ports, request.Port)}
	entries := subjectEntries(policy, subject)
	switch request.Kind {
	case KindHTTP:
		evaluatePlain(&result, entries, rule.ProtocolHTTP, true)
	case KindFTP:
		evaluatePlain(&result, entries, rule.ProtocolFTP, false)
	default:
		evaluateConnect(&result, policy, subject, entries, tlsEnabled)
		if result.Allowed && result.TLS == TLSBump && request.Kind == KindHTTPS {
			evaluateInner(&result, entries)
		}
	}
	return result
}

// evaluatePlain handles http and ftp requests: rules for URLs and single
// ports, then the port table, then domain rules.
func evaluatePlain(result *Result, entries []entry, protocol string, urls bool) {
	request := result.Request
	if urls {
		result.Matches = append(result.Matches, matchURLs(entries, request.URL)...)
	}
	result.Matches = append(result.Matches, matchOverrides(entries, request, protocol)...)
	if len(result.Matches) > 0 {
		result.Allowed = true
		return
	}
	if result.PortProtocol != protocol {
		result.Reason = ReasonPortNotAllowed
		return
	}
	result.Matches = matchDomains(entries, request.Host)
	result.Allowed = len(result.Matches) > 0
	if !result.Allowed {
		result.Reason = ReasonNoMatch
	}
}

// evaluateConnect decides whether the CONNECT is allowed and whether it is
// decrypted.
func evaluateConnect(result *Result, policy store.Policy, subject Subject, entries []entry, tlsEnabled bool) {
	request := result.Request
	var urlHosts []Match
	if tlsEnabled {
		urlHosts = matchURLHosts(entries, request.Host, request.Port)
	}
	tunnel := matchOverrides(entries, request, rule.ProtocolTunnel)
	https := matchOverrides(entries, request, rule.ProtocolHTTPS)
	var connectMatches []Match
	connectMatches = append(connectMatches, urlHosts...)
	connectMatches = append(connectMatches, tunnel...)
	connectMatches = append(connectMatches, https...)
	if len(connectMatches) == 0 {
		if result.PortProtocol != rule.ProtocolHTTPS && result.PortProtocol != rule.ProtocolTunnel {
			result.Reason = ReasonPortNotAllowed
			return
		}
		connectMatches = matchDomains(entries, request.Host)
		if len(connectMatches) == 0 {
			result.Reason = ReasonNoMatch
			return
		}
	}
	result.Allowed = true
	result.Matches = connectMatches
	result.TLS, result.TLSReason = tlsDecision(policy, subject, entries, request, tlsEnabled, urlHosts, tunnel, https)
}

// tlsDecision follows the order of the ssl_bump lines.
func tlsDecision(policy store.Policy, subject Subject, entries []entry, request Request, tlsEnabled bool,
	urlHosts, tunnel, https []Match) (string, string) {
	switch {
	case !tlsEnabled:
		return TLSSplice, ReasonTLSDisabled
	case len(tunnel) > 0:
		return TLSSplice, ReasonTunnelRule
	case len(urlHosts) > 0:
		return TLSBump, ReasonURLRule
	case portProtocol(policy.Ports, request.Port) == rule.ProtocolTunnel:
		return TLSSplice, ReasonTunnelPort
	case domainListMatches(policy.TLSExceptions, request.Host):
		return TLSSplice, ReasonException
	case presetNoBumpMatches(entries, request.Host):
		return TLSSplice, ReasonPresetNoBump
	}
	if forcedBumpMatches(entries, request, portProtocol(policy.Ports, request.Port) == rule.ProtocolHTTPS) {
		if neverDecrypts(policy, subject) {
			return TLSSplice, ReasonHostNever
		}
		return TLSBump, ReasonDestination
	}
	if decrypts(policy, subject) && (portProtocol(policy.Ports, request.Port) == rule.ProtocolHTTPS || len(https) > 0) {
		return TLSBump, ReasonInspectionOn
	}
	return TLSSplice, ReasonInspectionOff
}

// evaluateInner checks the decrypted request inside an allowed CONNECT.
func evaluateInner(result *Result, entries []entry) {
	request := result.Request
	inner := matchURLs(entries, request.URL)
	inner = append(inner, matchOverrides(entries, request, rule.ProtocolHTTPS)...)
	if len(inner) == 0 && result.PortProtocol == rule.ProtocolHTTPS {
		inner = matchDomains(entries, request.Host)
	}
	if len(inner) == 0 {
		result.Allowed = false
		result.Reason = ReasonPathNotAllowed
		return
	}
	result.Matches = inner
}

// decrypts reports whether TLS connections of the subject are decrypted on
// https ports.
func decrypts(policy store.Policy, subject Subject) bool {
	if subject.Address == "" {
		for _, group := range policy.Groups {
			for _, id := range subject.GroupIDs {
				if group.ID == id && group.TLSBump {
					return true
				}
			}
		}
		return false
	}
	for _, address := range policy.DecryptedAddresses() {
		if address == subject.Address {
			return true
		}
	}
	return false
}

// subjectEntries collects the entries of the subject's rules and presets.
func subjectEntries(policy store.Policy, subject Subject) []entry {
	presets := make(map[int64]store.PolicyPreset, len(policy.Presets))
	for _, preset := range policy.Presets {
		presets[preset.ID] = preset
	}
	var entries []entry
	add := func(target store.PolicyTarget, source Source) {
		for _, item := range target.Entries {
			entries = append(entries, entry{match: Match{Source: source, Kind: item.Kind, Value: item.Value, Override: item.Override},
				forceBump: item.TLSBump})
		}
		for _, presetID := range target.PresetIDs {
			preset := presets[presetID]
			presetSource := source
			presetSource.PresetID = presetID
			for _, item := range preset.Entries {
				entries = append(entries, entry{match: Match{Source: presetSource, Kind: item.Kind, Value: item.Value},
					noBump: preset.NoBump, forceBump: preset.ForceBump})
			}
		}
	}
	if subject.ClientID > 0 {
		for _, client := range policy.Clients {
			if client.ID == subject.ClientID {
				add(client, Source{ClientID: client.ID})
			}
		}
	}
	for _, group := range policy.Groups {
		for _, id := range subject.GroupIDs {
			if group.ID == id {
				add(group, Source{GroupID: group.ID})
			}
		}
	}
	return entries
}

func portProtocol(ports []store.Port, port int) string {
	for _, candidate := range ports {
		if candidate.Port == port {
			return candidate.Protocol
		}
	}
	return ""
}

// domainMatches reports whether a dstdomain value matches host. A wildcard
// ".example.com" matches example.com and every subdomain.
func domainMatches(kind rule.Kind, value, host string) bool {
	switch kind {
	case rule.Domain:
		return host == value
	case rule.Wildcard:
		return host == value[1:] || strings.HasSuffix(host, value)
	}
	return false
}

func domainListMatches(list []store.Entry, host string) bool {
	for _, item := range list {
		if domainMatches(item.Kind, item.Value, host) {
			return true
		}
	}
	return false
}

// matchDomains returns domain entries without port override that match host.
func matchDomains(entries []entry, host string) []Match {
	var matches []Match
	for _, item := range entries {
		if item.match.Override.IsZero() && domainMatches(item.match.Kind, item.match.Value, host) {
			matches = append(matches, item.match)
		}
	}
	return matches
}

// matchOverrides returns domain entries bound to the request's port with the
// given protocol.
func matchOverrides(entries []entry, request Request, protocol string) []Match {
	var matches []Match
	for _, item := range entries {
		override := item.match.Override
		if override.Port == request.Port && override.Protocol == protocol &&
			domainMatches(item.match.Kind, item.match.Value, request.Host) {
			matches = append(matches, item.match)
		}
	}
	return matches
}

// matchURLs returns URL and prefix entries that match url.
func matchURLs(entries []entry, url string) []Match {
	if url == "" {
		return nil
	}
	var matches []Match
	for _, item := range entries {
		switch item.match.Kind {
		case rule.URL:
			if url == item.match.Value {
				matches = append(matches, item.match)
			}
		case rule.Prefix:
			if strings.HasPrefix(url, item.match.Value) {
				matches = append(matches, item.match)
			}
		}
	}
	return matches
}

// matchURLHosts returns https URL and prefix entries for host and port: the
// CONNECT to them is allowed so that the URL can be checked after
// decryption.
func matchURLHosts(entries []entry, host string, port int) []Match {
	var matches []Match
	for _, item := range entries {
		if (item.match.Kind == rule.URL || item.match.Kind == rule.Prefix) && rule.IsHTTPS(item.match.Value) {
			urlHost, urlPort := rule.URLHostPort(item.match.Value)
			if urlHost == host && urlPort == port {
				matches = append(matches, item.match)
			}
		}
	}
	return matches
}

// forcedBumpMatches reports whether a domain entry that is always decrypted
// matches the request: without port on an https port, or with an https
// override on the request's port.
func forcedBumpMatches(entries []entry, request Request, httpsPort bool) bool {
	for _, item := range entries {
		match := item.match
		if !item.forceBump || !match.Kind.IsDomainKind() || !domainMatches(match.Kind, match.Value, request.Host) {
			continue
		}
		if (match.Override.IsZero() && httpsPort) ||
			(match.Override.Port == request.Port && match.Override.Protocol == rule.ProtocolHTTPS) {
			return true
		}
	}
	return false
}

// neverDecrypts reports whether the subject is a client with TLS mode
// "splice".
func neverDecrypts(policy store.Policy, subject Subject) bool {
	if subject.Address == "" {
		return false
	}
	for _, client := range policy.Clients {
		for _, address := range client.Addresses {
			if address == subject.Address {
				return client.TLSMode == store.TLSSplice
			}
		}
	}
	return false
}

// presetNoBumpMatches reports whether a domain entry of a "never decrypt"
// preset matches host.
func presetNoBumpMatches(entries []entry, host string) bool {
	for _, item := range entries {
		if item.noBump && item.match.Kind.IsDomainKind() && domainMatches(item.match.Kind, item.match.Value, host) {
			return true
		}
	}
	return false
}
