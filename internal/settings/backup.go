package settings

import (
	"fmt"
	"time"
)

// BackupValues configure the nightly backup of database and settings.
type BackupValues struct {
	Enabled bool `yaml:"enabled"`
	// Time is the time of day (HH:MM) in the time zone of the interface.
	Time string `yaml:"time"`
	// Keep is the number of backups kept; older ones are deleted.
	Keep int `yaml:"keep"`
}

// Limits of the number of backups kept.
const (
	MinBackupKeep = 1
	MaxBackupKeep = 90
)

// DefaultBackup are the backup settings of a new installation: one backup
// every night at 02:00, the last seven are kept.
func DefaultBackup() BackupValues {
	return BackupValues{Enabled: true, Time: "02:00", Keep: 7}
}

// Validate checks the backup settings.
func (b BackupValues) Validate() error {
	if _, err := time.Parse(ClockLayout, b.Time); err != nil {
		return fmt.Errorf("backup.time must be HH:MM: %q", b.Time)
	}
	if b.Keep < MinBackupKeep || b.Keep > MaxBackupKeep {
		return fmt.Errorf("backup.keep must be between %d and %d", MinBackupKeep, MaxBackupKeep)
	}
	return nil
}
