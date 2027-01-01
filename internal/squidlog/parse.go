// Package squidlog parses access log lines written with the logformat Format.
// The last three fields (source port, address and port of the destination)
// are evidence in the log file and are not evaluated; logs of older
// configurations lack them. The fields from %ssl::bump_mode on are optional so
// that logs of Squid builds without TLS support can still be read.
package squidlog

import (
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/fromix-de/libgate/validate"
	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/store"
)

// Format is the Squid logformat patchGate writes and reads.
const Format = "%ts.%03tu %6tr %>a %Ss/%03>Hs %rm %ru %mt %ssl::bump_mode %err_code %>p %<a %<p"

// ErrMalformed is returned for lines that do not match the expected format.
var ErrMalformed = errors.New("malformed access log line")

const (
	baseFieldCount = 7
	tlsFieldCount  = 9
	fullFieldCount = 12
)

var (
	timestampPattern  = regexp.MustCompile(`^[0-9]{1,12}\.[0-9]{3}$`)
	resultCodePattern = regexp.MustCompile(`^[A-Z_]{1,64}$`)
	methodPattern     = regexp.MustCompile(`^[A-Z_-]{1,32}$`)
	mimePattern       = regexp.MustCompile(`^[A-Za-z0-9!#$&^_.+/;=-]{1,128}$`)
	bumpModePattern   = regexp.MustCompile(`^(-|[a-z-]{1,32})$`)
	errCodePattern    = regexp.MustCompile(`^(-|[A-Za-z0-9_]{1,64})$`)
)

const (
	maxURLLength = 8192
	// otherMethod stands for a request method with other characters than those
	// of methodPattern.
	otherMethod = "OTHER"
)

// Parse converts one log line into a LogEntry. Host is set to the requested
// host name when it is a valid hostname and empty otherwise.
func Parse(line string) (store.LogEntry, error) {
	fields := strings.Fields(line)
	switch len(fields) {
	case baseFieldCount, tlsFieldCount, fullFieldCount:
	default:
		return store.LogEntry{}, ErrMalformed
	}
	bumpMode, errCode := "-", "-"
	if len(fields) >= tlsFieldCount {
		bumpMode, errCode = fields[7], fields[8]
		if !bumpModePattern.MatchString(bumpMode) || !errCodePattern.MatchString(errCode) {
			return store.LogEntry{}, ErrMalformed
		}
	}
	timestamp, err := parseTimestamp(fields[0])
	if err != nil {
		return store.LogEntry{}, err
	}
	elapsed, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || elapsed < 0 {
		return store.LogEntry{}, ErrMalformed
	}
	client, err := validate.IPAddress(fields[2])
	if err != nil {
		return store.LogEntry{}, ErrMalformed
	}
	resultCode, status, err := parseResult(fields[3])
	if err != nil {
		return store.LogEntry{}, err
	}
	// These fields come from the client or the server. An unusual one must not
	// hide the request.
	method, requestURL, mime := fields[4], fields[5], fields[6]
	if !methodPattern.MatchString(method) {
		method = otherMethod
	}
	if len(requestURL) > maxURLLength {
		requestURL = strings.ToValidUTF8(requestURL[:maxURLLength], "")
	}
	if !mimePattern.MatchString(mime) {
		mime = "-"
	}
	entry := store.LogEntry{
		Time:       timestamp,
		ElapsedMS:  elapsed,
		ClientIP:   client.String(),
		ResultCode: resultCode,
		HTTPStatus: status,
		Method:     method,
		URL:        requestURL,
		Host:       extractHost(method, requestURL),
		MIME:       mime,
		BumpMode:   bumpMode,
		ErrCode:    errCode,
	}
	// Squid can log a blocked GET after CONNECT as NONE_NONE/403.
	// A 403 from the origin alone does not indicate a proxy denial.
	entry.Denied = strings.HasPrefix(resultCode, "TCP_DENIED") || errCode == "ERR_ACCESS_DENIED" || entry.ProtocolError()
	return entry, nil
}

func parseTimestamp(field string) (time.Time, error) {
	if !timestampPattern.MatchString(field) {
		return time.Time{}, ErrMalformed
	}
	seconds, millis, _ := strings.Cut(field, ".")
	secondValue, err := strconv.ParseInt(seconds, 10, 64)
	if err != nil {
		return time.Time{}, ErrMalformed
	}
	milliValue, err := strconv.ParseInt(millis, 10, 64)
	if err != nil {
		return time.Time{}, ErrMalformed
	}
	return time.UnixMilli(secondValue*1000 + milliValue), nil
}

func parseResult(field string) (string, int, error) {
	code, statusText, ok := strings.Cut(field, "/")
	if !ok || !resultCodePattern.MatchString(code) || len(statusText) != 3 {
		return "", 0, ErrMalformed
	}
	status, err := strconv.Atoi(statusText)
	if err != nil || status < 0 {
		return "", 0, ErrMalformed
	}
	return code, status, nil
}

// extractHost returns the validated destination host of a request.
func extractHost(method, requestURL string) string {
	var host string
	if method == "CONNECT" {
		host, _, _ = validate.CutPort(requestURL)
	} else if parsed, err := url.Parse(requestURL); err == nil {
		host = parsed.Hostname()
	}
	canonical, err := validate.URLHost(host)
	if err != nil {
		return ""
	}
	return canonical
}

// ExactURL returns the URL of an http request or of a request inside a
// decrypted https connection when it can be approved exactly (no query
// string, strictly valid).
func ExactURL(entry store.LogEntry) (string, bool) {
	if entry.Method == "CONNECT" {
		return "", false
	}
	normalized, err := rule.Normalize(rule.URL, entry.URL)
	return normalized, err == nil
}

// ConnectPort returns the destination port of a CONNECT request.
func ConnectPort(entry store.LogEntry) (int, bool) {
	if entry.Method != "CONNECT" {
		return 0, false
	}
	return AuthorityPort(entry.URL)
}

// AuthorityPort returns the port of "host:port" or "[v6]:port".
func AuthorityPort(authority string) (int, bool) {
	index := strings.LastIndexByte(authority, ':')
	if index < 0 {
		return 0, false
	}
	port, err := strconv.Atoi(authority[index+1:])
	return port, err == nil && port > 0 && port < 65536
}

// URLPrefixes returns the path prefixes of an http or https request that can
// be approved.
func URLPrefixes(entry store.LogEntry) []string {
	if entry.Method == "CONNECT" {
		return nil
	}
	return rule.PrefixCandidates(entry.URL)
}
