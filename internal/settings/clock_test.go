package settings

import (
	"testing"
	"time"
)

func TestLastSlot(t *testing.T) {
	berlin, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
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
