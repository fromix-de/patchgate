package notify

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log/slog"
	"mime"
	"mime/quotedprintable"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fromix-de/patchgate/internal/anomaly"
	"github.com/fromix-de/patchgate/internal/config"
	"github.com/fromix-de/patchgate/internal/i18n"
	"github.com/fromix-de/patchgate/internal/settings"
	"github.com/fromix-de/patchgate/internal/store"
)

var berlin = mustLocation("Europe/Berlin")

func mustLocation(name string) *time.Location {
	location, err := time.LoadLocation(name)
	if err != nil {
		panic(err)
	}
	return location
}

func TestEventKeysMatchTheirSources(t *testing.T) {
	sources := []string{EventNewHosts, anomaly.BlockSpike, anomaly.FanOut, anomaly.IPTargets, anomaly.UnusualHour,
		anomaly.DeniedPorts, anomaly.SilentHosts, store.EventCertExpiry, store.EventSquidConfig, store.EventSquidRestart,
		store.EventTLSInactive, store.EventCertHelper}
	if strings.Join(sources, ",") != strings.Join(settings.NotifyEvents, ",") {
		t.Errorf("settings.NotifyEvents = %v, sources = %v", settings.NotifyEvents, sources)
	}
}

func TestLastSlot(t *testing.T) {
	cases := []struct{ now, want string }{
		{"2026-12-08T08:00:00+01:00", "2026-12-08T07:00:00+01:00"},
		{"2026-12-08T07:00:00+01:00", "2026-12-08T07:00:00+01:00"},
		{"2026-12-08T06:59:00+01:00", "2026-12-07T07:00:00+01:00"},
		{"2026-03-29T08:00:00+02:00", "2026-03-29T07:00:00+02:00"}, // after the switch to summer time
	}
	for _, c := range cases {
		now, _ := time.Parse(time.RFC3339, c.now)
		want, _ := time.Parse(time.RFC3339, c.want)
		got, err := LastSlot(now, "07:00", berlin)
		if err != nil || !got.Equal(want) {
			t.Errorf("LastSlot(%s) = %s, %v; want %s", c.now, got, err, want)
		}
	}
}

func translator(t *testing.T) i18n.Translator {
	t.Helper()
	catalog, err := i18n.Load("", "de")
	if err != nil {
		t.Fatal(err)
	}
	return catalog.Translator("de")
}

func TestRenderFillsTheDefaultTexts(t *testing.T) {
	end := time.Date(2026, 12, 8, 7, 0, 0, 0, berlin)
	digest := Example(end)
	message := Render(digest, settings.DefaultNotify(), translator(t), berlin, Sender{Hostname: "proxy01", Product: "patchGate"})
	if message.Subject != "patchGate auf proxy01: Zusammenfassung vom 2026-12-08 (3)" {
		t.Errorf("subject = %q", message.Subject)
	}
	for _, want := range []string{
		"Zeitraum 2026-12-07 07:00 – 2026-12-08 07:00",
		"Neue Hosts (1)\n- pc-buchhaltung-04 (192.0.2.15), erstmals gesehen 2026-12-08 02:00",
		"Anomalien (1)\nAnstieg der Blockierungen:\n  - srv-backup (192.0.2.23): 148 Blockierungen in 24 Std., sonst Ø 12 pro Tag",
		"- 2026-12-07 22:00 bis 2026-12-07 23:00 (2-mal): Squid hat die Konfiguration abgelehnt",
	} {
		if !strings.Contains(message.Body, want) {
			t.Errorf("body misses %q:\n%s", want, message.Body)
		}
	}
}

func TestRenderCustomTexts(t *testing.T) {
	end := time.Date(2026, 12, 8, 7, 0, 0, 0, berlin)
	n := settings.DefaultNotify()
	n.Subject = "{new_hosts} | {count_system}"
	n.Body = "Hosts: {new_hosts}\nSystem: {system_events}\n{events}"
	digest := Digest{Start: end.Add(-24 * time.Hour), End: end,
		NewHosts: []store.Client{{Address: "192.0.2.1", CreatedAt: end.Add(-time.Hour)}, {Address: "192.0.2.2", CreatedAt: end.Add(-time.Hour)}}}
	message := Render(digest, n, translator(t), berlin, Sender{})
	if message.Subject != "- 192.0.2.1, erstmals gesehen 2026-12-08 06:00 - 192.0.2.2, erstmals gesehen 2026-12-08 06:00 | 0" {
		t.Errorf("subject must be one line: %q", message.Subject)
	}
	if !strings.Contains(message.Body, "System: keine\nNeue Hosts (2)") || strings.Contains(message.Body, "Systemereignisse (") {
		t.Errorf("body = %q", message.Body)
	}
}

// fakeMailer records the messages or fails with err.
type fakeMailer struct {
	sent []Message
	err  error
}

func (m *fakeMailer) Send(_ context.Context, _ string, _ []string, message Message, _ time.Time) error {
	if m.err != nil {
		return m.err
	}
	m.sent = append(m.sent, message)
	return nil
}

func newService(t *testing.T, now *time.Time) (*Service, *fakeMailer) {
	t.Helper()
	db, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "test.db"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	cfg := config.Defaults()
	values := settings.FromConfig(cfg)
	values.UI.DefaultLanguage, values.UI.Timezone = "de", "Europe/Berlin"
	values.Notify.Enabled, values.Notify.Recipients = true, []string{"it@example.org"}
	live, err := settings.NewLive(cfg, values)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := i18n.Load("", "de")
	if err != nil {
		t.Fatal(err)
	}
	mailer := &fakeMailer{}
	return &Service{Store: db, Live: live, Catalog: catalog, Mailer: mailer, Hostname: "proxy01",
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return *now }}, mailer
}

func TestRunSendsOncePerDayAndOnlyWithEvents(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 8, 6, 0, 0, 0, berlin)
	service, mailer := newService(t, &now)
	if err := service.Arm(ctx, service.Live.Values()); err != nil {
		t.Fatal(err)
	}
	q := service.Store.Q()

	// A day without events closes the period without an e-mail.
	now = time.Date(2026, 12, 8, 7, 5, 0, 0, berlin)
	if err := service.Run(ctx); err != nil || len(mailer.sent) != 0 {
		t.Fatalf("day without events: %v, %d mails", err, len(mailer.sent))
	}

	if _, err := q.CreateClient(ctx, "192.0.2.15", "", time.Date(2026, 12, 8, 9, 0, 0, 0, berlin)); err != nil {
		t.Fatal(err)
	}
	if err := q.RecordSystemEvent(ctx, store.EventCertHelper, "timeout", time.Date(2026, 12, 8, 10, 0, 0, 0, berlin)); err != nil {
		t.Fatal(err)
	}
	// Not yet due.
	now = time.Date(2026, 12, 9, 6, 55, 0, 0, berlin)
	if err := service.Run(ctx); err != nil || len(mailer.sent) != 0 {
		t.Fatalf("before the time: %v, %d mails", err, len(mailer.sent))
	}

	// The delivery fails twice: one audit entry, the failure is kept.
	now = time.Date(2026, 12, 9, 7, 0, 0, 0, berlin)
	mailer.err = errors.New("connection refused")
	for range 2 {
		if err := service.Run(ctx); err == nil {
			t.Fatal("failed delivery not reported")
		}
	}
	failure, err := service.LastFailure(ctx)
	if err != nil || failure == nil || failure.Error != "connection refused" {
		t.Fatalf("failure = %+v, %v", failure, err)
	}

	mailer.err = nil
	now = time.Date(2026, 12, 9, 7, 5, 0, 0, berlin)
	if err := service.Run(ctx); err != nil || len(mailer.sent) != 1 {
		t.Fatalf("retry: %v, %d mails", err, len(mailer.sent))
	}
	if body := mailer.sent[0].Body; !strings.Contains(body, "192.0.2.15") || !strings.Contains(body, "Zertifikats-Helfer antwortet nicht (timeout)") {
		t.Errorf("body = %s", body)
	}
	if failure, err := service.LastFailure(ctx); err != nil || failure != nil {
		t.Errorf("failure after success = %+v, %v", failure, err)
	}
	// Sent already for this day.
	if err := service.Run(ctx); err != nil || len(mailer.sent) != 1 {
		t.Fatalf("second run: %v, %d mails", err, len(mailer.sent))
	}
	audit, err := q.ListAudit(ctx, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for _, entry := range audit {
		actions = append(actions, entry.Action)
	}
	if got := strings.Join(actions, ","); got != "notify.sent,notify.failed" {
		t.Errorf("audit = %s", got)
	}
}

func TestCollectHonoursTheSelection(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 8, 7, 0, 0, 0, berlin)
	service, _ := newService(t, &now)
	q := service.Store.Q()
	if _, err := q.CreateClient(ctx, "192.0.2.15", "", now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := q.CreateClient(ctx, "192.0.2.16", "", now.Add(-48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{store.EventSquidConfig, store.EventCertHelper} {
		if err := q.RecordSystemEvent(ctx, kind, "x", now.Add(-time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	values := service.Live.Values()
	values.Notify.Events = []string{store.EventSquidConfig}
	digest, err := Collect(ctx, q, values, berlin, now.Add(-24*time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	if len(digest.NewHosts) != 0 || len(digest.System) != 1 || digest.System[0].Kind != store.EventSquidConfig {
		t.Errorf("digest = %+v", digest)
	}
	values.Notify.Events = []string{EventNewHosts}
	if digest, err = Collect(ctx, q, values, berlin, now.Add(-24*time.Hour), now); err != nil {
		t.Fatal(err)
	}
	if len(digest.NewHosts) != 1 || digest.NewHosts[0].Address != "192.0.2.15" || len(digest.System) != 0 {
		t.Errorf("digest = %+v", digest)
	}
}

// smtpServer accepts one SMTP session and returns the message data.
func smtpServer(t *testing.T) (string, <-chan string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	data := make(chan string, 1)
	go func() {
		defer close(data)
		conn, err := listener.Accept()
		if closeErr := listener.Close(); closeErr != nil {
			t.Error(closeErr)
		}
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		write := func(line string) {
			if _, err := io.WriteString(conn, line+"\r\n"); err != nil {
				t.Error(err)
			}
		}
		write("220 test")
		var message strings.Builder
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			switch command := strings.ToUpper(strings.Fields(line + " x")[0]); command {
			case "DATA":
				write("354 go ahead")
				for {
					line, err := reader.ReadString('\n')
					if err != nil || line == ".\r\n" {
						break
					}
					message.WriteString(line)
				}
				write("250 queued")
			case "QUIT":
				write("221 bye")
				data <- message.String()
				return
			default:
				write("250 ok")
			}
		}
	}()
	return listener.Addr().String(), data
}

func TestSMTPDeliversEncodedMessage(t *testing.T) {
	addr, data := smtpServer(t)
	mailer := SMTP{Addr: addr, Timeout: 5 * time.Second, Hello: "proxy01"}
	message := Message{Subject: "Zusammenfassung für proxy01", Body: "Zeile 1 mit Ümlaut\n.\nZeile 3"}
	if err := mailer.Send(context.Background(), "patchgate@proxy01", []string{"it@example.org"}, message, time.Now()); err != nil {
		t.Fatal(err)
	}
	raw := <-data
	header, body, found := strings.Cut(raw, "\r\n\r\n")
	if !found {
		t.Fatalf("no header end: %q", raw)
	}
	var subject string
	for _, line := range strings.Split(header, "\r\n") {
		if value, ok := strings.CutPrefix(line, "Subject: "); ok {
			subject = value
		}
	}
	decoded, err := new(mime.WordDecoder).DecodeHeader(subject)
	if err != nil || decoded != message.Subject {
		t.Errorf("subject = %q (%q), %v", decoded, subject, err)
	}
	// The SMTP data writer doubles a leading dot.
	plain, err := io.ReadAll(quotedprintable.NewReader(strings.NewReader(strings.ReplaceAll(body, "\r\n..", "\r\n."))))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.ReplaceAll(string(plain), "\r\n", "\n"); strings.TrimSpace(got) != message.Body {
		t.Errorf("body = %q", got)
	}
}

func TestSMTPReportsRefusedConnection(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	err = SMTP{Addr: addr, Timeout: time.Second, Hello: "proxy01"}.Send(context.Background(), "a@example.org", []string{"b@example.org"}, Message{}, time.Now())
	if err == nil || !strings.Contains(err.Error(), "connect to") {
		t.Errorf("err = %v", err)
	}
}
