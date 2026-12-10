package settings

import (
	"errors"
	"fmt"
	"net/mail"
	"regexp"
	"strings"
	"time"
)

// NotifyValues configure the daily notification e-mail.
type NotifyValues struct {
	Enabled    bool     `yaml:"enabled"`
	Recipients []string `yaml:"recipients"`
	// Sender is the From address; empty uses patchgate@<host name>.
	Sender string `yaml:"sender"`
	// Time is the time of day (HH:MM) in the time zone of the interface.
	Time   string   `yaml:"time"`
	Events []string `yaml:"events"`
	// Subject and Body are templates with placeholders; empty uses the
	// default text of the interface language.
	Subject string `yaml:"subject"`
	Body    string `yaml:"body"`
}

// Notification events. The anomaly keys match the indicators of package
// anomaly, the system keys the event kinds of package store.
var NotifyEvents = []string{
	"new_hosts",
	"block_spike", "fan_out", "ip_destinations", "unusual_hour", "denied_ports", "silent_hosts",
	"certificate", "squid_config", "squid_restart", "tls_inactive", "cert_helper",
}

// NotifyPlaceholders are the placeholders of subject and body.
var NotifyPlaceholders = []string{
	"hostname", "product", "date", "period",
	"count", "count_hosts", "count_anomalies", "count_system",
	"new_hosts", "anomalies", "system_events", "events",
}

// NotifyTimeLayout is the layout of NotifyValues.Time.
const NotifyTimeLayout = "15:04"

// Limits of the notification values.
const (
	maxRecipients  = 20
	maxSubjectSize = 200
	maxBodySize    = 10_000
)

// placeholderPattern matches a placeholder such as {hostname}.
var placeholderPattern = regexp.MustCompile(`\{([a-z_]+)\}`)

// DefaultNotify are the notification settings of a new installation:
// switched off, all events selected.
func DefaultNotify() NotifyValues {
	return NotifyValues{Time: "07:00", Events: append([]string(nil), NotifyEvents...)}
}

// Selected reports whether event is selected.
func (n NotifyValues) Selected(event string) bool {
	return contains(n.Events, event)
}

// Validate checks the notification settings.
func (n NotifyValues) Validate() error {
	if _, err := time.Parse(NotifyTimeLayout, n.Time); err != nil {
		return fmt.Errorf("notifications.time must be HH:MM: %q", n.Time)
	}
	if n.Enabled && len(n.Recipients) == 0 {
		return errors.New("notifications.recipients: at least one address is required")
	}
	if len(n.Recipients) > maxRecipients {
		return fmt.Errorf("notifications.recipients: at most %d addresses", maxRecipients)
	}
	for _, recipient := range n.Recipients {
		if err := ValidateAddress(recipient); err != nil {
			return fmt.Errorf("notifications.recipients: %w", err)
		}
	}
	if n.Sender != "" {
		if err := ValidateAddress(n.Sender); err != nil {
			return fmt.Errorf("notifications.sender: %w", err)
		}
	}
	seen := map[string]bool{}
	for _, event := range n.Events {
		if !contains(NotifyEvents, event) || seen[event] {
			return fmt.Errorf("notifications.events: unknown or repeated event %q", event)
		}
		seen[event] = true
	}
	if strings.ContainsAny(n.Subject, "\r\n") || len(n.Subject) > maxSubjectSize {
		return fmt.Errorf("notifications.subject must be one line of at most %d characters", maxSubjectSize)
	}
	if len(n.Body) > maxBodySize {
		return fmt.Errorf("notifications.body must not exceed %d characters", maxBodySize)
	}
	if err := CheckPlaceholders(n.Subject); err != nil {
		return fmt.Errorf("notifications.subject: %w", err)
	}
	if err := CheckPlaceholders(n.Body); err != nil {
		return fmt.Errorf("notifications.body: %w", err)
	}
	return nil
}

// ValidateAddress accepts a bare e-mail address (name@domain) without a
// display name.
func ValidateAddress(address string) error {
	parsed, err := mail.ParseAddress(address)
	if err != nil || parsed.Name != "" || parsed.Address != address {
		return fmt.Errorf("invalid e-mail address %q", address)
	}
	return nil
}

// CheckPlaceholders rejects unknown placeholders in text.
func CheckPlaceholders(text string) error {
	for _, match := range placeholderPattern.FindAllStringSubmatch(text, -1) {
		if !contains(NotifyPlaceholders, match[1]) {
			return fmt.Errorf("unknown placeholder {%s}", match[1])
		}
	}
	return nil
}

// FillPlaceholders replaces the placeholders in text with values. Unknown
// placeholders stay as they are.
func FillPlaceholders(text string, values map[string]string) string {
	return placeholderPattern.ReplaceAllStringFunc(text, func(match string) string {
		if value, ok := values[match[1:len(match)-1]]; ok {
			return value
		}
		return match
	})
}
