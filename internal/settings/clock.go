package settings

import (
	"fmt"
	"time"
)

// ClockLayout is the layout of a time of day such as NotifyValues.Time and
// BackupValues.Time (HH:MM).
const ClockLayout = "15:04"

// LastSlot returns the most recent time of day at clock (HH:MM) in location
// that is not after now.
func LastSlot(now time.Time, clock string, location *time.Location) (time.Time, error) {
	at, err := time.Parse(ClockLayout, clock)
	if err != nil {
		return time.Time{}, fmt.Errorf("time of day %q: %w", clock, err)
	}
	local := now.In(location)
	slot := time.Date(local.Year(), local.Month(), local.Day(), at.Hour(), at.Minute(), 0, 0, location)
	if slot.After(now) {
		slot = time.Date(local.Year(), local.Month(), local.Day()-1, at.Hour(), at.Minute(), 0, 0, location)
	}
	return slot, nil
}
