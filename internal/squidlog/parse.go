// Package squidlog parses access log lines written with the logformat
//
//	%ts.%03tu %6tr %>a %Ss/%03>Hs %rm %ru %mt %ssl::bump_mode %err_code
//
// The last two fields are optional so that logs of Squid builds without
// TLS support (which do not know %ssl::bump_mode) can still be read.
package squidlog

import (
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/store"
	"github.com/fromix-de/patchgate/internal/validate"
)

// ErrMalformed is returned for lines that do not match the expected format.
var ErrMalformed = errors.New("malformed access log line")

const (
	baseFieldCount = 7
	tlsFieldCount  = 9
)

var (
	timestampPattern  = regexp.MustCompile(`^[0-9]{1,12}\.[0-9]{3}$`)
	resultCodePattern = regexp.MustCompile(`^[A-Z_]{1,64}$`)
	methodPattern     = regexp.MustCompile(`^[A-Z_-]{1,32}$`)
	mimePattern       = regexp.MustCompile(`^[A-Za-z0-9!#$&^_.+/;=-]{1,128}$`)
	bumpModePattern   = regexp.MustCompile(`^(-|[a-z-]{1,32})$`)
	errCodePattern    = regexp.MustCompile(`^(-|[A-Za-z0-9_]{1,64})$`)
	maxURLLength      = 8192
)

// Parse converts one log line into a LogEntry. Host is set to the requested
// host name when it is a valid hostname and empty otherwise.
func Parse(line string) (store.LogEntry, error) {
	fields := strings.Fields(line)
	if len(fields) != baseFieldCount && len(fields) != tlsFieldCount {
		return store.LogEntry{}, ErrMalformed
	}
	bumpMode, errCode := "-", "-"
	if len(fields) == tlsFieldCount {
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
	method, requestURL, mime := fields[4], fields[5], fields[6]
	if !methodPattern.MatchString(method) || len(requestURL) > maxURLLength || !validMIME(mime) {
		return store.LogEntry{}, ErrMalformed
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
	entry.Denied = strings.HasPrefix(resultCode, "TCP_DENIED") || entry.ProtocolError()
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

func validMIME(mime string) bool {
	return mime == "-" || mimePattern.MatchString(mime)
}

// extractHost returns the validated destination host of a request.
func extractHost(method, requestURL string) string {
	var host string
	if method == "CONNECT" {
		host = connectHost(requestURL)
	} else if parsed, err := url.Parse(requestURL); err == nil {
		host = parsed.Hostname()
	}
	canonical, err := validate.Hostname(host)
	if err != nil {
		return ""
	}
	return canonical
}

func connectHost(authority string) string {
	if strings.HasPrefix(authority, "[") {
		return ""
	}
	host, _, _ := strings.Cut(authority, ":")
	return host
}

// ExactURL returns the URL of an http request or of a request inside a
// decrypted https connection when it can be approved exactly (no query
// string, strictly valid).
func ExactURL(entry store.LogEntry) (string, bool) {
	if entry.Method == "CONNECT" {
		return "", false
	}
	normalized, err := validate.WebURL(entry.URL)
	return normalized, err == nil
}

// URLPrefixes returns the path prefixes of an http or https request that can
// be approved.
func URLPrefixes(entry store.LogEntry) []string {
	if entry.Method == "CONNECT" {
		return nil
	}
	return rule.PrefixCandidates(entry.URL)
}
