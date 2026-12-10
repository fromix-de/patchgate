package notify

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/fromix-de/patchgate/internal/anomaly"
	"github.com/fromix-de/patchgate/internal/i18n"
	"github.com/fromix-de/patchgate/internal/settings"
	"github.com/fromix-de/patchgate/internal/store"
)

// Keys in the meta table.
const (
	metaLastSent = "notify.last_sent" // end of the last summary period, unix seconds
	metaError    = "notify.error"     // last delivery error, empty after a success
	metaErrorAt  = "notify.error_at"  // unix seconds
)

// maxCatchUp limits how far back a summary reaches, for example after the
// notification was switched off for a long time.
const maxCatchUp = 7 * 24 * time.Hour

// Service builds and sends the daily summary.
type Service struct {
	Store    *store.Store
	Live     *settings.Live
	Catalog  *i18n.Catalog
	Mailer   Mailer
	Hostname string
	Logger   *slog.Logger
	Now      func() time.Time
}

// Failure is the last failed delivery.
type Failure struct {
	Error string
	At    time.Time
}

// Run sends the summary of the period that ended at the last scheduled
// time, unless it was sent already. A period without events is closed
// without an e-mail. After a failed delivery the next run tries again.
func (s *Service) Run(ctx context.Context) error {
	values := s.Live.Values()
	if !values.Notify.Enabled {
		return nil
	}
	location := s.Live.Location()
	end, err := LastSlot(s.Now(), values.Notify.Time, location)
	if err != nil {
		return err
	}
	q := s.Store.Q()
	last, err := s.lastSent(ctx, q)
	if err != nil || !last.Before(end) {
		return err
	}
	start := last
	if start.Before(end.Add(-maxCatchUp)) {
		start = end.Add(-24 * time.Hour)
	}
	digest, err := Collect(ctx, q, values, location, start, end)
	if err != nil {
		return err
	}
	if digest.Count() > 0 {
		message := Render(digest, values.Notify, s.Catalog.Translator(values.UI.DefaultLanguage), location, s.sender(values))
		if err := s.Mailer.Send(ctx, s.from(values.Notify), values.Notify.Recipients, message, s.Now()); err != nil {
			return errors.Join(err, s.recordFailure(ctx, q, err))
		}
		s.audit(ctx, q, "notify.sent", fmt.Sprintf("events=%d recipients=%s", digest.Count(), strings.Join(values.Notify.Recipients, ",")))
	}
	return s.recordSent(ctx, q, end)
}

// LastSlot returns the most recent time of day at clock (HH:MM) in location
// that is not after now.
func LastSlot(now time.Time, clock string, location *time.Location) (time.Time, error) {
	at, err := time.Parse(settings.NotifyTimeLayout, clock)
	if err != nil {
		return time.Time{}, fmt.Errorf("notification time: %w", err)
	}
	local := now.In(location)
	slot := time.Date(local.Year(), local.Month(), local.Day(), at.Hour(), at.Minute(), 0, 0, location)
	if slot.After(now) {
		slot = time.Date(local.Year(), local.Month(), local.Day()-1, at.Hour(), at.Minute(), 0, 0, location)
	}
	return slot, nil
}

// Arm marks the most recent scheduled time as done, so that switching the
// notification on sends the first summary at the next scheduled time.
func (s *Service) Arm(ctx context.Context, values settings.Values) error {
	slot, err := LastSlot(s.Now(), values.Notify.Time, s.Live.Location())
	if err != nil {
		return err
	}
	return s.recordSent(ctx, s.Store.Q(), slot)
}

// Preview renders the summary with example events, as values would send
// it.
func (s *Service) Preview(values settings.Values) Message {
	location := s.Live.Location()
	return Render(Example(s.Now()), values.Notify, s.Catalog.Translator(values.UI.DefaultLanguage),
		location, s.sender(values))
}

// SendTest sends the preview to the recipients of values. The subject is
// marked as a test.
func (s *Service) SendTest(ctx context.Context, values settings.Values) error {
	if len(values.Notify.Recipients) == 0 {
		return errors.New("no recipients")
	}
	message := s.Preview(values)
	message.Subject = s.Catalog.Translator(values.UI.DefaultLanguage).T("notify.test_prefix") + " " + message.Subject
	return s.Mailer.Send(ctx, s.from(values.Notify), values.Notify.Recipients, message, s.Now())
}

// LastFailure returns the last failed delivery, or nil when the last
// delivery succeeded.
func (s *Service) LastFailure(ctx context.Context) (*Failure, error) {
	q := s.Store.Q()
	text, err := metaOrEmpty(ctx, q, metaError)
	if err != nil || text == "" {
		return nil, err
	}
	at, err := metaTime(ctx, q, metaErrorAt)
	if err != nil {
		return nil, err
	}
	return &Failure{Error: text, At: at}, nil
}

func (s *Service) sender(values settings.Values) Sender {
	return Sender{Hostname: s.Hostname, Product: s.Live.Config().Product.Name}
}

// from returns the sender address; without one patchgate@<host name>.
func (s *Service) from(n settings.NotifyValues) string {
	if n.Sender != "" {
		return n.Sender
	}
	return "patchgate@" + s.Hostname
}

func (s *Service) lastSent(ctx context.Context, q store.Queries) (time.Time, error) {
	return metaTime(ctx, q, metaLastSent)
}

func (s *Service) recordSent(ctx context.Context, q store.Queries, end time.Time) error {
	return errors.Join(
		q.SetMeta(ctx, metaLastSent, strconv.FormatInt(end.Unix(), 10)),
		q.SetMeta(ctx, metaError, ""),
	)
}

// recordFailure keeps the error for the overview. The audit log receives
// it once, not on every retry.
func (s *Service) recordFailure(ctx context.Context, q store.Queries, sendErr error) error {
	previous, err := metaOrEmpty(ctx, q, metaError)
	if err != nil {
		return err
	}
	if previous != sendErr.Error() {
		s.audit(ctx, q, "notify.failed", sendErr.Error())
	}
	return errors.Join(
		q.SetMeta(ctx, metaError, sendErr.Error()),
		q.SetMeta(ctx, metaErrorAt, strconv.FormatInt(s.Now().Unix(), 10)),
	)
}

// audit records an action of the service. A failure is logged; it does
// not stop the delivery.
func (s *Service) audit(ctx context.Context, q store.Queries, action, details string) {
	err := q.AddAudit(ctx, store.AuditEntry{Time: s.Now(), Username: AuditUser, Action: action, Details: details})
	if err != nil {
		s.Logger.Error("audit failed", "action", action, "error", err)
	}
}

// AuditUser is the user name of audit entries written by the service.
const AuditUser = "system"

func metaOrEmpty(ctx context.Context, q store.Queries, key string) (string, error) {
	value, err := q.GetMeta(ctx, key)
	if errors.Is(err, store.ErrNotFound) {
		return "", nil
	}
	return value, err
}

func metaTime(ctx context.Context, q store.Queries, key string) (time.Time, error) {
	text, err := metaOrEmpty(ctx, q, key)
	if err != nil || text == "" {
		return time.Time{}, err
	}
	seconds, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return time.Time{}, fmt.Errorf("meta %s: %w", key, err)
	}
	return time.Unix(seconds, 0), nil
}

// Example returns a summary with one event of each kind, for the preview
// and the test e-mail.
func Example(now time.Time) Digest {
	end := now.Truncate(time.Minute)
	return Digest{
		Start: end.Add(-24 * time.Hour),
		End:   end,
		NewHosts: []store.Client{{Address: "192.0.2.15", Alias: "pc-buchhaltung-04",
			CreatedAt: end.Add(-5 * time.Hour)}},
		Anomalies: []Finding{{Key: anomaly.BlockSpike, Host: anomaly.Host{Address: "192.0.2.23",
			Name: "srv-backup", Detail: []string{"148", "12"}}}},
		System: []store.SystemEvent{{Kind: store.EventSquidConfig, Detail: "squid -k parse: FATAL: Bungled squid.conf line 12",
			FirstAt: end.Add(-9 * time.Hour), LastAt: end.Add(-8 * time.Hour), Count: 2}},
	}
}
