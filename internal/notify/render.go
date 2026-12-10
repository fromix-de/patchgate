package notify

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/fromix-de/patchgate/internal/anomaly"
	"github.com/fromix-de/patchgate/internal/i18n"
	"github.com/fromix-de/patchgate/internal/settings"
	"github.com/fromix-de/patchgate/internal/store"
)

// Message is a rendered e-mail.
type Message struct {
	Subject string
	Body    string
}

// Formats of dates and times in the e-mail.
const (
	dateLayout = "2006-01-02"
	timeLayout = "2006-01-02 15:04"
)

// Sender describes the box in the e-mail.
type Sender struct {
	Hostname string
	Product  string
}

// Render fills subject and body of n, or the default texts of the
// translator's language, with the events of digest.
func Render(digest Digest, n settings.NotifyValues, translator i18n.Translator, location *time.Location, sender Sender) Message {
	subject, body := n.Subject, n.Body
	if subject == "" {
		subject = translator.T("notify.default_subject")
	}
	if body == "" {
		body = translator.T("notify.default_body")
	}
	w := writer{t: translator, location: location}
	hosts, anomalies, system := w.newHosts(digest.NewHosts), w.anomalies(digest.Anomalies), w.system(digest.System)
	values := map[string]string{
		"hostname":        sender.Hostname,
		"product":         sender.Product,
		"date":            digest.End.In(location).Format(dateLayout),
		"period":          w.time(digest.Start) + " – " + w.time(digest.End),
		"count":           strconv.Itoa(digest.Count()),
		"count_hosts":     strconv.Itoa(len(digest.NewHosts)),
		"count_anomalies": strconv.Itoa(len(digest.Anomalies)),
		"count_system":    strconv.Itoa(len(digest.System)),
		"new_hosts":       w.orNone(hosts),
		"anomalies":       w.orNone(anomalies),
		"system_events":   w.orNone(system),
		"events": w.sections(
			section{"notify.section.new_hosts", len(digest.NewHosts), hosts},
			section{"notify.section.anomalies", len(digest.Anomalies), anomalies},
			section{"notify.section.system", len(digest.System), system},
		),
	}
	// Lists contain line breaks; the subject must stay one line.
	subject = strings.Join(strings.Fields(settings.FillPlaceholders(subject, values)), " ")
	return Message{Subject: subject, Body: settings.FillPlaceholders(body, values)}
}

// writer formats the lists of the e-mail.
type writer struct {
	t        i18n.Translator
	location *time.Location
}

type section struct {
	heading string
	count   int
	lines   []string
}

func (w writer) time(t time.Time) string { return t.In(w.location).Format(timeLayout) }

func (w writer) orNone(lines []string) string {
	if len(lines) == 0 {
		return w.t.T("notify.none")
	}
	return strings.Join(lines, "\n")
}

// sections joins the non-empty sections, each under its heading.
func (w writer) sections(sections ...section) string {
	var parts []string
	for _, s := range sections {
		if s.count > 0 {
			parts = append(parts, w.t.T(s.heading, s.count)+"\n"+strings.Join(s.lines, "\n"))
		}
	}
	if len(parts) == 0 {
		return w.t.T("notify.none")
	}
	return strings.Join(parts, "\n\n")
}

func hostLabel(name, address string) string {
	if name == "" || name == address {
		return address
	}
	return fmt.Sprintf("%s (%s)", name, address)
}

func (w writer) newHosts(clients []store.Client) []string {
	lines := make([]string, 0, len(clients))
	for _, client := range clients {
		lines = append(lines, w.t.T("notify.host_line", hostLabel(client.DisplayName(), client.Address), w.time(client.CreatedAt)))
	}
	return lines
}

// anomalies lists the findings grouped by indicator, in the order given.
func (w writer) anomalies(findings []Finding) []string {
	var lines []string
	previous := ""
	for _, finding := range findings {
		if finding.Key != previous {
			lines = append(lines, w.t.T("anomaly."+finding.Key+".title")+":")
			previous = finding.Key
		}
		lines = append(lines, fmt.Sprintf("  - %s: %s", hostLabel(finding.Host.Name, finding.Host.Address),
			anomaly.Describe(w.t, finding.Key, finding.Host.Detail)))
	}
	return lines
}

func (w writer) system(events []store.SystemEvent) []string {
	lines := make([]string, 0, len(events))
	for _, event := range events {
		text := w.eventText(event)
		if event.Count == 1 {
			lines = append(lines, w.t.T("notify.system_once", w.time(event.FirstAt), text))
		} else {
			lines = append(lines, w.t.T("notify.system_repeated", w.time(event.FirstAt), w.time(event.LastAt), event.Count, text))
		}
	}
	return lines
}

// eventText describes a system event in the language of the e-mail.
func (w writer) eventText(event store.SystemEvent) string {
	key := "notify.text." + event.Kind
	switch event.Kind {
	case store.EventTLSInactive:
		return w.t.T(key, w.t.T("notify.tls_reason."+event.Detail))
	case store.EventCertExpiry:
		notAfter, err := time.Parse(time.RFC3339, event.Detail)
		if err != nil {
			return w.t.T(key, event.Detail)
		}
		return w.t.T(key, w.time(notAfter))
	}
	return w.t.T(key, event.Detail)
}
