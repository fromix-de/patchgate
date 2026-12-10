package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/settings"
	"github.com/fromix-de/patchgate/internal/squidconf"
	"github.com/fromix-de/patchgate/internal/store"
	"github.com/fromix-de/patchgate/internal/validate"
)

var (
	errInvalidTTL   = errors.New("invalid ttl")
	errInvalidInput = errors.New("invalid input")
	errLastAdmin    = errors.New("last administrator")
	errWeakPassword = errors.New("password too short")
	errBadPassword  = errors.New("current password wrong")
	errPTRLookup    = errors.New("reverse lookup failed")
	// errTLSCertificate: TLS inspection cannot be switched on without a
	// usable certificate of the selected mode.
	errTLSCertificate = errors.New("no usable certificate for TLS inspection")
	errProxyListen    = errors.New("invalid proxy port")
)

// pathID parses a positive integer path parameter.
func pathID(r *http.Request, name string) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue(name), 10, 64)
	return id, err == nil && id > 0
}

// formID parses a positive integer form value.
func formID(r *http.Request, name string) (int64, error) {
	id, err := strconv.ParseInt(r.PostFormValue(name), 10, 64)
	if err != nil || id <= 0 {
		return 0, errInvalidInput
	}
	return id, nil
}

// formIDs parses all values of a multi-value form field.
func formIDs(r *http.Request, name string) ([]int64, error) {
	if err := r.ParseForm(); err != nil {
		return nil, errInvalidInput
	}
	values := r.PostForm[name]
	ids := make([]int64, 0, len(values))
	for _, value := range values {
		id, err := strconv.ParseInt(value, 10, 64)
		if err != nil || id <= 0 {
			return nil, errInvalidInput
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// queryID parses an optional positive integer query parameter.
func queryID(r *http.Request, name string) int64 {
	id, err := strconv.ParseInt(r.URL.Query().Get(name), 10, 64)
	if err != nil || id < 0 {
		return 0
	}
	return id
}

// redirect sends the browser to a local target, optionally with a
// success message key.
func redirect(w http.ResponseWriter, r *http.Request, target, okKey string) {
	http.Redirect(w, r, withParam(target, "ok", okKey), http.StatusSeeOther)
}

// fail redirects back with an error message key, or answers with a plain
// error for unexpected failures.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, target string, err error) {
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	key := errorKey(err)
	if key == "internal" {
		s.logger.Error("request failed", "method", r.Method, "path", r.URL.Path, "error", err)
	}
	http.Redirect(w, r, withParam(target, "err", key), http.StatusSeeOther)
}

// serverError answers a failed read-only request.
func (s *Server) serverError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	s.logger.Error("request failed", "method", r.Method, "path", r.URL.Path, "error", err)
	http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
}

func withParam(target, name, value string) string {
	if value == "" {
		return target
	}
	separator := "?"
	if strings.Contains(target, "?") {
		separator = "&"
	}
	return target + separator + name + "=" + url.QueryEscape(value)
}

// errorKey maps errors to message keys of the "flash" namespace.
func errorKey(err error) string {
	mapping := []struct {
		target error
		key    string
	}{
		{validate.ErrInvalidHostname, "invalid_hostname"},
		{validate.ErrInvalidWildcard, "invalid_wildcard"},
		{validate.ErrInvalidURL, "invalid_url"},
		{validate.ErrInvalidIP, "invalid_ip"},
		{validate.ErrInvalidName, "invalid_name"},
		{validate.ErrInvalidUsername, "invalid_username"},
		{validate.ErrInvalidText, "invalid_text"},
		{rule.ErrUnknownKind, "invalid_input"},
		{rule.ErrInvalidOverride, "invalid_port"},
		{rule.ErrInvalidTLSBump, "invalid_tls_bump"},
		{store.ErrConflict, "exists"},
		{store.ErrInvalidTarget, "invalid_input"},
		{store.ErrInvalidIgnore, "invalid_ignore"},
		{store.ErrInvalidTLSMode, "invalid_input"},
		{squidconf.ErrParse, "squid_parse"},
		{squidconf.ErrReconfigure, "squid_reload"},
		{squidconf.ErrUnsafeValue, "squid_parse"},
		{errInvalidTTL, "invalid_ttl"},
		{errInvalidInput, "invalid_input"},
		{errLastAdmin, "last_admin"},
		{errWeakPassword, "weak_password"},
		{errBadPassword, "bad_password"},
		{errPTRLookup, "ptr_failed"},
		{errTLSCertificate, "tls_certificate"},
		{errProxyListen, "proxy_listen"},
		{settings.ErrChangedOnDisk, "settings_changed"},
	}
	for _, entry := range mapping {
		if errors.Is(err, entry.target) {
			return entry.key
		}
	}
	return "internal"
}

// backTo returns the form's return_to if it is a local path, otherwise
// fallback. Detail pages send it so that a save returns to the open tab.
func backTo(r *http.Request, fallback string) string {
	return safeReturn(r.PostFormValue("return_to"), fallback)
}

// safeReturn accepts only local absolute paths as redirect targets.
func safeReturn(value, fallback string) string {
	if value == "" || !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") || strings.ContainsAny(value, "\\\r\n") {
		return fallback
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "" || parsed.Host != "" {
		return fallback
	}
	return value
}

// parseExpiry reads the TTL fields of a form and returns the expiry time;
// the zero time means permanent. Only configured choices or a custom value
// up to the configured maximum are accepted.
func (s *Server) parseExpiry(r *http.Request, now time.Time) (time.Time, error) {
	return s.parseExpiryFields(r, now, "")
}

// parseExpiryFields reads the fields ttl, custom_amount and custom_unit,
// each with suffix appended to its name.
func (s *Server) parseExpiryFields(r *http.Request, now time.Time, suffix string) (time.Time, error) {
	choice := r.PostFormValue("ttl" + suffix)
	if choice == "0" {
		return time.Time{}, nil
	}
	if choice == "custom" {
		return s.parseCustomExpiry(r, now, suffix)
	}
	seconds, err := strconv.ParseInt(choice, 10, 64)
	if err != nil {
		return time.Time{}, errInvalidTTL
	}
	ttl := time.Duration(seconds) * time.Second
	for _, allowed := range s.conf().Rules.TTLChoices {
		if ttl == allowed {
			return now.Add(ttl), nil
		}
	}
	return time.Time{}, errInvalidTTL
}

func (s *Server) parseCustomExpiry(r *http.Request, now time.Time, suffix string) (time.Time, error) {
	amount, err := strconv.ParseInt(r.PostFormValue("custom_amount"+suffix), 10, 64)
	if err != nil || amount <= 0 {
		return time.Time{}, errInvalidTTL
	}
	units := map[string]time.Duration{"m": time.Minute, "h": time.Hour, "d": 24 * time.Hour}
	unit, ok := units[r.PostFormValue("custom_unit"+suffix)]
	if !ok || amount > int64(s.conf().Rules.MaxCustomTTL/unit) {
		return time.Time{}, errInvalidTTL
	}
	return now.Add(time.Duration(amount) * unit), nil
}

// audit records a change in the same transaction as the change itself.
func (s *Server) audit(ctx context.Context, q store.Queries, r *http.Request, action, details string) error {
	return q.AddAudit(ctx, store.AuditEntry{
		Time:       s.now(),
		Username:   currentUser(r).Username,
		RemoteAddr: s.remoteAddr(r),
		Action:     action,
		Details:    details,
	})
}

// ttlChoice is a selectable lifetime in forms.
type ttlChoice struct {
	Value    string
	Duration time.Duration
	Selected bool
}

// ttlChoices returns the configured lifetimes with the default selected.
func (s *Server) ttlChoices() []ttlChoice {
	choices := []ttlChoice{{Value: "0", Selected: s.conf().Rules.DefaultTTL == 0}}
	for _, choice := range s.conf().Rules.TTLChoices {
		choices = append(choices, ttlChoice{
			Value:    strconv.FormatInt(int64(choice/time.Second), 10),
			Duration: choice,
			Selected: choice == s.conf().Rules.DefaultTTL,
		})
	}
	return choices
}

// defaultTTLValue is the form value of the default lifetime.
func (s *Server) defaultTTLValue() string {
	if s.conf().Rules.DefaultTTL == 0 {
		return "0"
	}
	for _, choice := range s.ttlChoices() {
		if choice.Selected {
			return choice.Value
		}
	}
	return "0"
}
