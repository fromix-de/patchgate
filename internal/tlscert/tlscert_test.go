package tlscert

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/fromix-de/libgate/cert"
)

func TestModeStatus(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	certificate := &cert.Certificate{NotAfter: now.AddDate(1, 0, 0)}
	required := cert.Check{Name: cert.CheckCA, Required: true, OK: true}
	recommended := cert.Check{Name: cert.CheckPathLen}
	status := ModeStatus{Found: true, Cert: certificate, Checks: []cert.Check{required, recommended}}
	if !status.Usable() || !status.ExpiresWithin(now, 400*24*time.Hour) || status.ExpiresWithin(now, 30*24*time.Hour) {
		t.Error("status usable/expiry wrong")
	}
	required.OK = false
	if (ModeStatus{Found: true, Cert: certificate, Checks: []cert.Check{required}}).Usable() {
		t.Error("unusable certificate reported usable")
	}
}

func TestPortLines(t *testing.T) {
	conf := `http_port 3128
# http_port 192.0.2.10:3128 ssl-bump name=sg_bump tls-cert=/old.pem
http_port 192.0.2.10:3129 ssl-bump name=sg_bump     tls-cert=/etc/squid/ssl/proxy-ca.pem     generate-host-certificates=on
include /etc/squid/conf.d/*.conf
`
	got := portLines(conf)
	want := []string{"http_port 3128", "http_port 192.0.2.10:3129 ssl-bump name=sg_bump tls-cert=/etc/squid/ssl/proxy-ca.pem generate-host-certificates=on"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %q", got)
	}
	if lines := portLines("include /etc/squid/conf.d/*.conf\n"); len(lines) != 0 {
		t.Errorf("lines without port: %q", lines)
	}
}

func TestGate(t *testing.T) {
	answer := `{"status":{"modes":{"manual":{"found":false},"local_ca":{"found":true,"cert":{"subject":"CN=x"},"checks":[{"name":"ca","ok":true,"required":true}]}}}}`
	client := NewClient(func(context.Context, []string, []byte) ([]byte, error) {
		return []byte(answer), nil
	}, "/etc/patchgate/config.yaml")
	enabled, mode, listen := true, "local_ca", "192.0.2.10:3128"
	gate := NewGate(client, func() Switch { return Switch{Enabled: enabled, Mode: mode, Listen: listen} })
	if gate.Active() {
		t.Error("active before the helper reported a status")
	}
	if _, err := client.Status(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !gate.Active() {
		t.Errorf("not active with a usable certificate: %+v", gate.State())
	}
	mode = "manual"
	if gate.Active() {
		t.Error("active although the manual mode has no certificate")
	}
	mode, enabled = "local_ca", false
	if gate.Active() {
		t.Error("active although the switch is off")
	}
	enabled, listen = true, "3128"
	if gate.Active() {
		t.Error("active although the proxy port has no address")
	}
}
