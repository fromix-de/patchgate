package dnsptr

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestReverseName(t *testing.T) {
	cases := map[string]string{
		"192.0.2.10":  "10.2.0.192.in-addr.arpa.",
		"2001:db8::1": "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.",
	}
	for input, want := range cases {
		if got := ReverseName(netip.MustParseAddr(input)); got != want {
			t.Errorf("ReverseName(%s) = %s, want %s", input, got, want)
		}
	}
}

// serveOnce answers one query on a local UDP socket with the given PTR name
// and response code.
func serveOnce(t *testing.T, ptr string, rcode dnsmessage.RCode) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buffer := make([]byte, 512)
		length, peer, err := conn.ReadFrom(buffer)
		if err != nil {
			t.Errorf("read query: %v", err)
			return
		}
		response, err := buildResponse(buffer[:length], ptr, rcode)
		if err != nil {
			t.Errorf("build response: %v", err)
			return
		}
		if _, err := conn.WriteTo(response, peer); err != nil {
			t.Errorf("write response: %v", err)
		}
	}()
	return conn.LocalAddr().String()
}

func buildResponse(query []byte, ptr string, rcode dnsmessage.RCode) ([]byte, error) {
	var parser dnsmessage.Parser
	header, err := parser.Start(query)
	if err != nil {
		return nil, err
	}
	question, err := parser.Question()
	if err != nil {
		return nil, err
	}
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: header.ID, Response: true, RCode: rcode})
	if err := builder.StartQuestions(); err != nil {
		return nil, err
	}
	if err := builder.Question(question); err != nil {
		return nil, err
	}
	if err := builder.StartAnswers(); err != nil {
		return nil, err
	}
	if rcode == dnsmessage.RCodeSuccess {
		name, err := dnsmessage.NewName(ptr)
		if err != nil {
			return nil, err
		}
		resource := dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 600}
		if err := builder.PTRResource(resource, dnsmessage.PTRResource{PTR: name}); err != nil {
			return nil, err
		}
	}
	return builder.Finish()
}

func TestLookup(t *testing.T) {
	server := serveOnce(t, "Host-A.example.lan.", dnsmessage.RCodeSuccess)
	result, err := Resolver{Server: server, Timeout: 2 * time.Second}.Lookup(context.Background(), netip.MustParseAddr("192.0.2.10"))
	if err != nil {
		t.Fatal(err)
	}
	if result.Name != "host-a.example.lan" || result.TTL != 600*time.Second {
		t.Fatalf("result = %+v", result)
	}
}

func TestLookupNotFound(t *testing.T) {
	server := serveOnce(t, "", dnsmessage.RCodeNameError)
	_, err := Resolver{Server: server, Timeout: 2 * time.Second}.Lookup(context.Background(), netip.MustParseAddr("192.0.2.11"))
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

func TestLookupRejectsInvalidName(t *testing.T) {
	server := serveOnce(t, "bad_name<script>.example.", dnsmessage.RCodeSuccess)
	_, err := Resolver{Server: server, Timeout: 2 * time.Second}.Lookup(context.Background(), netip.MustParseAddr("192.0.2.12"))
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}
