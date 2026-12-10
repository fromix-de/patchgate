package settings

import (
	"strings"
	"testing"
)

func TestNotifyValidation(t *testing.T) {
	valid := DefaultNotify()
	valid.Enabled = true
	valid.Recipients = []string{"it@example.org", "soc@example.org"}
	valid.Subject = "{product} auf {hostname}: {count}"
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid values rejected: %v", err)
	}
	cases := map[string]func(*NotifyValues){
		"time":            func(n *NotifyValues) { n.Time = "7 Uhr" },
		"no recipient":    func(n *NotifyValues) { n.Recipients = nil },
		"display name":    func(n *NotifyValues) { n.Recipients = []string{"IT <it@example.org>"} },
		"bad address":     func(n *NotifyValues) { n.Recipients = []string{"it@"} },
		"bad sender":      func(n *NotifyValues) { n.Sender = "proxy" },
		"unknown event":   func(n *NotifyValues) { n.Events = []string{"new_hosts", "reboot"} },
		"repeated event":  func(n *NotifyValues) { n.Events = []string{"new_hosts", "new_hosts"} },
		"subject newline": func(n *NotifyValues) { n.Subject = "a\r\nBcc: x@example.org" },
		"placeholder":     func(n *NotifyValues) { n.Body = "{hostnme}" },
		"body size":       func(n *NotifyValues) { n.Body = strings.Repeat("x", maxBodySize+1) },
	}
	for name, change := range cases {
		values := valid
		values.Recipients = append([]string(nil), valid.Recipients...)
		change(&values)
		if values.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestFillPlaceholders(t *testing.T) {
	got := FillPlaceholders("{product} {count} {other} {x", map[string]string{"product": "patchGate", "count": "3"})
	if got != "patchGate 3 {other} {x" {
		t.Errorf("FillPlaceholders = %q", got)
	}
}

func TestNotifyValuesRoundTrip(t *testing.T) {
	cfg := testConfig(t)
	values := FromConfig(cfg)
	values.Notify.Enabled = true
	values.Notify.Recipients = []string{"it@example.org"}
	values.Notify.Events = []string{}
	values.Notify.Body = "Zeile 1\nZeile 2 {events}"
	data, err := Encode(values)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Decode(data, FromConfig(cfg))
	if err != nil {
		t.Fatal(err)
	}
	if !decoded.Notify.Enabled || decoded.Notify.Body != values.Notify.Body || len(decoded.Notify.Events) != 0 {
		t.Errorf("decoded = %+v", decoded.Notify)
	}
	// A file without the section keeps the defaults.
	decoded, err = Decode([]byte("product:\n  name: x\n"), FromConfig(cfg))
	if err != nil || len(decoded.Notify.Events) != len(NotifyEvents) || decoded.Notify.Time != "07:00" {
		t.Errorf("defaults = %+v, %v", decoded.Notify, err)
	}
}
