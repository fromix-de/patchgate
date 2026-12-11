package web

import (
	"net/http"
	"strings"

	"github.com/fromix-de/patchgate/internal/notify"
	"github.com/fromix-de/patchgate/internal/settings"
	"github.com/fromix-de/patchgate/internal/store"
)

// The notifications tab configures the daily summary e-mail. Preview and
// test e-mail use the values of the form, so they can be checked before
// saving.

// notifyEvent is a selectable event of the notifications tab.
type notifyEvent struct {
	Key   string
	Label string // i18n key
}

// notifyGroup is a heading with its events.
type notifyGroup struct {
	Heading string // i18n key
	Events  []notifyEvent
}

// notifyGroups lists the events in the order of settings.NotifyEvents.
// Anomaly indicators are named as on the overview.
func notifyGroups() []notifyGroup {
	groups := []notifyGroup{{Heading: "notify.group.hosts"}, {Heading: "notify.group.anomalies"}, {Heading: "notify.group.system"}}
	for _, key := range settings.NotifyEvents {
		switch {
		case key == notify.EventNewHosts:
			groups[0].Events = append(groups[0].Events, notifyEvent{key, "notify.event." + key})
		case isSystemEvent(key):
			groups[2].Events = append(groups[2].Events, notifyEvent{key, "notify.event." + key})
		default:
			groups[1].Events = append(groups[1].Events, notifyEvent{key, "anomaly." + key + ".title"})
		}
	}
	return groups
}

func isSystemEvent(key string) bool {
	switch key {
	case store.EventSquidConfig, store.EventSquidRestart, store.EventTLSInactive, store.EventCertHelper, store.EventCertExpiry, store.EventBackup:
		return true
	}
	return false
}

// loadNotify fills the data of the notifications tab. Empty texts show the
// default texts of the interface language.
func (s *Server) loadNotify(data *settingsPage) {
	n := data.Values.Notify
	translator := s.catalog.Translator(data.Values.UI.DefaultLanguage)
	data.NotifySubject, data.NotifyBody = n.Subject, n.Body
	if data.NotifySubject == "" {
		data.NotifySubject = translator.T("notify.default_subject")
	}
	if data.NotifyBody == "" {
		data.NotifyBody = translator.T("notify.default_body")
	}
	data.Recipients = strings.Join(n.Recipients, ", ")
	data.NotifyGroups = notifyGroups()
	data.Placeholders = settings.NotifyPlaceholders
	data.SMTP = s.live.Base().Mail.SMTP
	if s.notifier != nil {
		data.DefaultSender = "patchgate@" + s.notifier.Hostname
	}
}

// parseNotifications reads the notifications tab. A text equal to the
// default text of the interface language is stored empty, so that it
// follows a change of the language.
func (s *Server) parseNotifications(r *http.Request, values *settings.Values) {
	n := &values.Notify
	n.Enabled = formBool(r, "enabled")
	n.Recipients = nil
	for _, part := range strings.Split(r.PostFormValue("recipients"), ",") {
		if part = strings.TrimSpace(part); part != "" {
			n.Recipients = append(n.Recipients, part)
		}
	}
	n.Sender = strings.TrimSpace(r.PostFormValue("sender"))
	n.Time = strings.TrimSpace(r.PostFormValue("time"))
	selected := r.PostForm["event"]
	n.Events = []string{}
	for _, key := range settings.NotifyEvents {
		if contains(selected, key) {
			n.Events = append(n.Events, key)
		}
	}
	translator := s.catalog.Translator(values.UI.DefaultLanguage)
	n.Subject = strings.TrimSpace(r.PostFormValue("subject"))
	if n.Subject == translator.T("notify.default_subject") {
		n.Subject = ""
	}
	n.Body = strings.TrimSpace(strings.ReplaceAll(r.PostFormValue("body"), "\r\n", "\n"))
	if n.Body == strings.TrimSpace(translator.T("notify.default_body")) {
		n.Body = ""
	}
}

// handleNotification shows a preview, sends a test e-mail or restores the
// default texts.
func (s *Server) handleNotification(w http.ResponseWriter, r *http.Request) {
	back := "/settings?tab=notifications"
	if s.notifier == nil {
		s.fail(w, r, back, errInvalidInput)
		return
	}
	values := s.live.Values()
	s.parseNotifications(r, &values)
	action := r.PathValue("action")
	if action == "reset" {
		values.Notify.Subject, values.Notify.Body = "", ""
		s.saveNotifications(w, r, values)
		return
	}
	data := s.settingsPage("notifications", values)
	if err := values.Validate(s.live.Base(), s.catalog.Languages()); err != nil {
		data.Error = err.Error()
		s.renderSettings(w, r, http.StatusBadRequest, data)
		return
	}
	switch action {
	case "preview":
		preview := s.notifier.Preview(values)
		data.Preview = &preview
	case "test":
		if err := s.notifier.SendTest(r.Context(), values); err != nil {
			s.logger.Warn("test e-mail failed", "error", err)
			data.TestError = err.Error()
			s.renderSettings(w, r, http.StatusBadGateway, data)
			return
		}
		if err := s.audit(r.Context(), s.store.Q(), r, "notify.test", strings.Join(values.Notify.Recipients, ",")); err != nil {
			s.logger.Error("audit failed", "error", err)
		}
		data.TestSent = true
	default:
		http.NotFound(w, r)
		return
	}
	s.renderSettings(w, r, http.StatusOK, data)
}

// saveNotifications stores the values of the notifications tab. Switching
// the notification on marks the most recent scheduled time as done.
func (s *Server) saveNotifications(w http.ResponseWriter, r *http.Request, values settings.Values) {
	wasEnabled := s.live.Values().Notify.Enabled
	if !s.saveSettings(w, r, "notifications", values) {
		return
	}
	if values.Notify.Enabled && !wasEnabled && s.notifier != nil {
		if err := s.notifier.Arm(r.Context(), values); err != nil {
			s.fail(w, r, "/settings?tab=notifications", err)
			return
		}
	}
	redirect(w, r, "/settings?tab=notifications", "saved")
}
