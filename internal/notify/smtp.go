package notify

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/smtp"
	"strings"
	"time"
)

// Mailer delivers a message.
type Mailer interface {
	Send(ctx context.Context, from string, to []string, message Message, now time.Time) error
}

// SMTP delivers messages to a local mail server without authentication or
// TLS, as OpenBSD's smtpd on 127.0.0.1:25 accepts them.
type SMTP struct {
	Addr    string
	Timeout time.Duration
	// Hello is the host name in the HELO/EHLO greeting and the Message-ID.
	Hello string
}

// Send delivers message to all recipients in one transaction.
func (s SMTP) Send(ctx context.Context, from string, to []string, message Message, now time.Time) error {
	data, err := compose(from, to, message, now, s.Hello)
	if err != nil {
		return fmt.Errorf("compose: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", s.Addr)
	if err != nil {
		return fmt.Errorf("connect to %s: %w", s.Addr, err)
	}
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return errors.Join(fmt.Errorf("smtp: %w", err), conn.Close())
	}
	host, _, _ := net.SplitHostPort(s.Addr)
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return fmt.Errorf("smtp greeting: %w", err)
	}
	// QUIT closes the connection; after a failure it is closed here.
	if err := deliver(client, s.Hello, from, to, data); err != nil {
		return errors.Join(fmt.Errorf("smtp: %w", err), client.Close())
	}
	return nil
}

func deliver(client *smtp.Client, hello, from string, to []string, data []byte) error {
	if err := client.Hello(hello); err != nil {
		return err
	}
	if err := client.Mail(from); err != nil {
		return err
	}
	for _, recipient := range to {
		if err := client.Rcpt(recipient); err != nil {
			return fmt.Errorf("%s: %w", recipient, err)
		}
	}
	body, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := body.Write(data); err != nil {
		return err
	}
	if err := body.Close(); err != nil {
		return err
	}
	return client.Quit()
}

// compose builds a plain text message in UTF-8. The body is encoded as
// quoted-printable, the subject as an encoded word.
func compose(from string, to []string, message Message, now time.Time, hello string) ([]byte, error) {
	id := make([]byte, 12)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	var buffer bytes.Buffer
	headers := [][2]string{
		{"From", from},
		{"To", strings.Join(to, ", ")},
		{"Subject", mime.QEncoding.Encode("utf-8", message.Subject)},
		{"Date", now.Format(time.RFC1123Z)},
		{"Message-ID", fmt.Sprintf("<%s@%s>", hex.EncodeToString(id), hello)},
		{"MIME-Version", "1.0"},
		{"Content-Type", "text/plain; charset=utf-8"},
		{"Content-Transfer-Encoding", "quoted-printable"},
		{"Auto-Submitted", "auto-generated"},
	}
	for _, header := range headers {
		fmt.Fprintf(&buffer, "%s: %s\r\n", header[0], header[1])
	}
	buffer.WriteString("\r\n")
	encoder := quotedprintable.NewWriter(&buffer)
	if _, err := encoder.Write([]byte(message.Body)); err != nil {
		return nil, err
	}
	if err := encoder.Close(); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}
