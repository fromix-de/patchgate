// Package jobs contains periodic maintenance tasks.
package jobs

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/fromix-de/patchgate/internal/anomaly"
	"github.com/fromix-de/patchgate/internal/policy"
	"github.com/fromix-de/patchgate/internal/settings"
	"github.com/fromix-de/patchgate/internal/store"
	"github.com/fromix-de/patchgate/internal/tlscert"
)

// Every runs task immediately and then at every interval until ctx is
// cancelled. Task errors are logged; they do not stop the loop.
func Every(ctx context.Context, interval time.Duration, logger *slog.Logger, name string, task func(context.Context) error) error {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if err := task(ctx); err != nil && ctx.Err() == nil {
			logger.Error("periodic task failed", "task", name, "error", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// ExpireRules removes expired temporary rules and reloads Squid.
func ExpireRules(db *store.Store, applier *policy.Applier, logger *slog.Logger) func(context.Context) error {
	return func(ctx context.Context) error {
		now := time.Now()
		count, err := db.Q().CountExpiredRules(ctx, now)
		if err != nil || count == 0 {
			return err
		}
		return applier.Change(ctx, func(q store.Queries) error {
			removed, err := q.DeleteExpiredRules(ctx, now)
			if err == nil {
				logger.Info("expired rules removed", "count", removed)
			}
			return err
		})
	}
}

// SettleAnomalyReactions evaluates the anomaly indicators, so that an
// acknowledgement ends as soon as its host is no longer flagged, even when
// nobody opens the overview in the meantime.
func SettleAnomalyReactions(db *store.Store, live *settings.Live) func(context.Context) error {
	return func(ctx context.Context) error {
		_, err := anomaly.EvaluateAll(ctx, db.Q(), live.Values().Anomalies, time.Now(), live.Location())
		return err
	}
}

// PruneStats deletes dashboard aggregates older than retention, which is
// read on every run.
func PruneStats(db *store.Store, retention func() time.Duration, logger *slog.Logger) func(context.Context) error {
	return func(ctx context.Context) error {
		removed, err := db.Q().DeleteStatsBefore(ctx, time.Now().Add(-retention()))
		if err == nil && removed > 0 {
			logger.Info("old statistics removed", "rows", removed)
		}
		return err
	}
}

// PruneLogs deletes access log entries and system events older than
// retention, which is read on every run.
func PruneLogs(db *store.Store, retention func() time.Duration, logger *slog.Logger) func(context.Context) error {
	return func(ctx context.Context) error {
		before := time.Now().Add(-retention())
		removed, err := db.Q().DeleteLogEntriesBefore(ctx, before)
		if err != nil {
			return err
		}
		if removed > 0 {
			logger.Info("old access log entries removed", "count", removed)
		}
		if removed, err = db.Q().DeleteSystemEventsBefore(ctx, before); err == nil && removed > 0 {
			logger.Info("old system events removed", "count", removed)
		}
		return err
	}
}

// RefreshTLSStatus reads the certificate status and applies the policy, so
// that TLS inspection stops when the certificate of the selected mode
// expires or becomes unusable, and resumes when it is usable again. The
// policy is applied even if the status can not be read; TLS inspection then
// stays inactive. Problems are stored as system events; warnDays is read on
// every run.
func RefreshTLSStatus(certs *tlscert.Client, gate *tlscert.Gate, applier *policy.Applier, db *store.Store,
	warnDays func() int) func(context.Context) error {
	return func(ctx context.Context) error {
		_, statusErr := certs.Status(ctx)
		syncErr := applier.Sync(ctx)
		warn := time.Duration(warnDays()) * 24 * time.Hour
		recordErr := recordTLSEvents(ctx, db.Q(), gate.State(), statusErr, time.Now(), warn)
		return errors.Join(statusErr, syncErr, recordErr)
	}
}

// recordTLSEvents stores a failed helper call, TLS inspection that is
// switched on but not in effect, and a certificate that expires within warn.
func recordTLSEvents(ctx context.Context, q store.Queries, state tlscert.State, statusErr error, now time.Time, warn time.Duration) error {
	var errs []error
	if statusErr != nil {
		errs = append(errs, q.RecordSystemEvent(ctx, store.EventCertHelper, statusErr.Error(), now))
	}
	if !state.Enabled {
		return errors.Join(errs...)
	}
	switch {
	case !state.ListenOK:
		errs = append(errs, q.RecordSystemEvent(ctx, store.EventTLSInactive, store.TLSInactiveAddress, now))
	case state.Known && !state.Cert.Usable():
		errs = append(errs, q.RecordSystemEvent(ctx, store.EventTLSInactive, store.TLSInactiveCertificate, now))
	case state.Active && state.Cert.ExpiresWithin(now, warn):
		errs = append(errs, q.RecordSystemEvent(ctx, store.EventCertExpiry, state.Cert.Cert.NotAfter.UTC().Format(time.RFC3339), now))
	}
	return errors.Join(errs...)
}
