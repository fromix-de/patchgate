// Package jobs contains periodic maintenance tasks.
package jobs

import (
	"context"
	"errors"
	"time"

	"github.com/fromix-de/libgate/alarm"
	"github.com/fromix-de/libgate/notify"
	"github.com/fromix-de/patchgate/internal/policy"
	"github.com/fromix-de/patchgate/internal/store"
	"github.com/fromix-de/patchgate/internal/tlscert"
)

// RefreshTLSStatus reads the certificate status and applies the policy, so
// that TLS inspection stops when the certificate of the selected mode
// expires or becomes unusable, and resumes when it is usable again. The
// policy is applied even if the status can not be read; TLS inspection then
// stays inactive. Problems are stored as system events; warnDays is read on
// every run. A missing certificate cache is created again with a restart of
// Squid, which does not run without it.
func RefreshTLSStatus(certs *tlscert.Client, gate *tlscert.Gate, applier *policy.Applier, db *store.Store,
	warnDays func() int, board *notify.Board) func(context.Context) error {
	return func(ctx context.Context) error {
		_, statusErr := certs.Status(ctx)
		syncErr := applier.Sync(ctx)
		var restartErr error
		if status, known := certs.Cached(); known && status.CertDBMissing && gate.Active() {
			restartErr = applier.Restart(ctx)
		}
		warn := time.Duration(warnDays()) * 24 * time.Hour
		now := time.Now()
		recordErr := board.Report(ctx, db.Q().Queries, now, tlsAlarms(gate.State(), statusErr, now, warn))
		return errors.Join(statusErr, syncErr, restartErr, recordErr)
	}
}

// tlsAlarms names a failed helper call, TLS inspection that is switched on
// but not in effect, and a certificate that expires within warn.
func tlsAlarms(state tlscert.State, statusErr error, now time.Time, warn time.Duration) []alarm.Alarm {
	var list []alarm.Alarm
	if statusErr != nil {
		list = append(list, alarm.Alarm{Event: store.EventCertHelper, Detail: statusErr.Error()})
	}
	if !state.Enabled {
		return list
	}
	switch {
	case !state.ListenOK:
		list = append(list, alarm.Alarm{Event: store.EventTLSInactive, Detail: store.TLSInactiveAddress})
	case state.Known && !state.Cert.Usable():
		list = append(list, alarm.Alarm{Event: store.EventTLSInactive, Detail: store.TLSInactiveCertificate})
	case state.Active && state.Cert.ExpiresWithin(now, warn):
		list = append(list, alarm.Alarm{Event: store.EventCertExpiry, Detail: state.Cert.Cert.NotAfter.UTC().Format(time.RFC3339)})
	}
	return list
}
