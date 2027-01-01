package policy

import (
	"context"
	"errors"
	"log/slog"
	"testing"

	"github.com/fromix-de/libgate/firewall"
	"github.com/fromix-de/libgate/gatectl"

	"github.com/fromix-de/patchgate/internal/store"
)

// TestFirewallFollowsPorts checks that a changed port table reaches the
// packet filter once, and that a failure is shown, does not undo the change
// and is tried again.
func TestFirewallFollowsPorts(t *testing.T) {
	applier, db, _, _ := newTestApplier(t)
	var calls []string
	var fail error
	var sent gatectl.Outbound
	resolver := "127.0.0.1:53"
	applier.Firewall = firewall.New(func(_ context.Context, d gatectl.Outbound) error {
		calls = append(calls, d.Proxy.Ports)
		sent = d
		return fail
	}, func() gatectl.Outbound {
		return gatectl.Outbound{DNS: gatectl.AddrTarget(resolver), Mail: gatectl.AddrTarget("127.0.0.1:25")}
	}, slog.New(slog.DiscardHandler))
	ctx := context.Background()
	put := func(port int) {
		t.Helper()
		if err := applier.Change(ctx, func(q store.Queries) error { return q.PutPort(ctx, store.Port{Port: port, Protocol: "https"}) }); err != nil {
			t.Fatal(err)
		}
	}
	put(443)
	if err := applier.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 || calls[0] != "443" {
		t.Fatalf("calls = %q", calls)
	}
	fail = errors.New("rules differ")
	put(8443)
	if ports, err := db.Q().ListPorts(ctx); err != nil || len(ports) != 2 || applier.Firewall.Problem() != "rules differ" {
		t.Fatalf("ports %v, error %v, shown %q", ports, err, applier.Firewall.Problem())
	}
	fail = nil
	if err := applier.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 3 || calls[2] != "443, 8443" || applier.Firewall.Problem() != "" {
		t.Errorf("calls = %q, shown %q", calls, applier.Firewall.Problem())
	}
	// A changed resolver of patchGate itself reaches the filter as well.
	if len(sent.DNS.Hosts) != 0 || sent.DNS.Any || len(sent.Mail.Hosts) != 0 {
		t.Errorf("local servers sent: %+v", sent)
	}
	resolver = "192.0.2.53:53"
	for range 2 {
		if err := applier.CheckFirewall(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if len(calls) != 4 || len(sent.DNS.Hosts) != 1 || sent.DNS.Hosts[0] != "192.0.2.53" {
		t.Errorf("calls = %q, sent %+v", calls, sent)
	}
}
