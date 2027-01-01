package settings

import "testing"

func TestNotifyValuesRoundTrip(t *testing.T) {
	cfg := testConfig(t)
	values := FromConfig(cfg)
	values.Notify.Enabled = true
	values.Notify.Recipients = []string{"it@example.org"}
	values.Notify.Events = []string{}
	values.Notify.Body = "Zeile 1\nZeile 2 {events}"
	data, err := Format.Encode(values)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Format.Decode(data, FromConfig(cfg))
	if err != nil {
		t.Fatal(err)
	}
	if !decoded.Notify.Enabled || decoded.Notify.Body != values.Notify.Body || len(decoded.Notify.Events) != 0 {
		t.Errorf("decoded = %+v", decoded.Notify)
	}
	// A file without the section keeps the defaults.
	decoded, err = Format.Decode([]byte("product:\n  footer: x\n"), FromConfig(cfg))
	if err != nil || len(decoded.Notify.Events) != len(NotifyEvents) || decoded.Notify.Time != "07:00" {
		t.Errorf("defaults = %+v, %v", decoded.Notify, err)
	}
}
