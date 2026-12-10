// Package dnsptr performs reverse (PTR) lookups by querying one configured
// resolver directly over UDP. It reads no system files, which keeps the
// unveil(2) set of the daemon minimal.
package dnsptr

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/fromix-de/patchgate/internal/validate"
)

// ErrNotFound is returned when the address has no PTR record.
var ErrNotFound = errors.New("no ptr record")

const maxResponseSize = 1232

// Resolver queries one DNS server.
type Resolver struct {
	Server  string // ip:port
	Timeout time.Duration
}

// Result is a validated PTR answer.
type Result struct {
	Name string
	TTL  time.Duration
}

// Lookup returns the PTR name of addr.
func (r Resolver) Lookup(ctx context.Context, addr netip.Addr) (Result, error) {
	question, err := dnsmessage.NewName(ReverseName(addr))
	if err != nil {
		return Result{}, fmt.Errorf("build reverse name: %w", err)
	}
	id, err := randomID()
	if err != nil {
		return Result{}, err
	}
	query, err := buildQuery(id, question)
	if err != nil {
		return Result{}, err
	}
	response, err := r.exchange(ctx, query)
	if err != nil {
		return Result{}, err
	}
	return parseResponse(response, id, question)
}

// ReverseName returns the in-addr.arpa or ip6.arpa name for addr.
func ReverseName(addr netip.Addr) string {
	addr = addr.Unmap()
	var builder strings.Builder
	if addr.Is4() {
		octets := addr.As4()
		for i := len(octets) - 1; i >= 0; i-- {
			fmt.Fprintf(&builder, "%d.", octets[i])
		}
		builder.WriteString("in-addr.arpa.")
		return builder.String()
	}
	const hexDigits = "0123456789abcdef"
	bytes := addr.As16()
	for i := len(bytes) - 1; i >= 0; i-- {
		builder.WriteByte(hexDigits[bytes[i]&0x0f])
		builder.WriteByte('.')
		builder.WriteByte(hexDigits[bytes[i]>>4])
		builder.WriteByte('.')
	}
	builder.WriteString("ip6.arpa.")
	return builder.String()
}

func randomID() (uint16, error) {
	var buffer [2]byte
	if _, err := rand.Read(buffer[:]); err != nil {
		return 0, fmt.Errorf("generate query id: %w", err)
	}
	return binary.BigEndian.Uint16(buffer[:]), nil
}

func buildQuery(id uint16, name dnsmessage.Name) ([]byte, error) {
	builder := dnsmessage.NewBuilder(make([]byte, 0, 128), dnsmessage.Header{ID: id, RecursionDesired: true})
	if err := builder.StartQuestions(); err != nil {
		return nil, fmt.Errorf("build query: %w", err)
	}
	if err := builder.Question(dnsmessage.Question{Name: name, Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET}); err != nil {
		return nil, fmt.Errorf("build query: %w", err)
	}
	query, err := builder.Finish()
	if err != nil {
		return nil, fmt.Errorf("build query: %w", err)
	}
	return query, nil
}

func (r Resolver) exchange(ctx context.Context, query []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, r.Timeout)
	defer cancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "udp", r.Server)
	if err != nil {
		return nil, fmt.Errorf("dial resolver: %w", err)
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, fmt.Errorf("set deadline: %w", err)
		}
	}
	if _, err := conn.Write(query); err != nil {
		return nil, fmt.Errorf("send query: %w", err)
	}
	buffer := make([]byte, maxResponseSize)
	length, err := conn.Read(buffer)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	return buffer[:length], nil
}

func parseResponse(response []byte, id uint16, question dnsmessage.Name) (Result, error) {
	var parser dnsmessage.Parser
	header, err := parser.Start(response)
	if err != nil {
		return Result{}, fmt.Errorf("parse response: %w", err)
	}
	if header.ID != id || !header.Response {
		return Result{}, errors.New("response does not match query")
	}
	if header.RCode == dnsmessage.RCodeNameError {
		return Result{}, ErrNotFound
	}
	if header.RCode != dnsmessage.RCodeSuccess {
		return Result{}, fmt.Errorf("resolver answered %s", header.RCode)
	}
	if err := checkQuestion(&parser, question); err != nil {
		return Result{}, err
	}
	return firstPTR(&parser, question)
}

func checkQuestion(parser *dnsmessage.Parser, expected dnsmessage.Name) error {
	questions, err := parser.AllQuestions()
	if err != nil {
		return fmt.Errorf("parse question: %w", err)
	}
	if len(questions) != 1 || !strings.EqualFold(questions[0].Name.String(), expected.String()) ||
		questions[0].Type != dnsmessage.TypePTR {
		return errors.New("response question does not match query")
	}
	return nil
}

func firstPTR(parser *dnsmessage.Parser, question dnsmessage.Name) (Result, error) {
	for {
		header, err := parser.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			return Result{}, ErrNotFound
		}
		if err != nil {
			return Result{}, fmt.Errorf("parse answer: %w", err)
		}
		if header.Type != dnsmessage.TypePTR || !strings.EqualFold(header.Name.String(), question.String()) {
			if err := parser.SkipAnswer(); err != nil {
				return Result{}, fmt.Errorf("skip answer: %w", err)
			}
			continue
		}
		record, err := parser.PTRResource()
		if err != nil {
			return Result{}, fmt.Errorf("parse ptr: %w", err)
		}
		name, err := validate.Hostname(strings.TrimSuffix(record.PTR.String(), "."))
		if err != nil {
			return Result{}, ErrNotFound
		}
		return Result{Name: name, TTL: time.Duration(header.TTL) * time.Second}, nil
	}
}
