// Package policy applies database changes to Squid. A change is committed
// to the database only if Squid accepts the resulting configuration.
package policy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/fromix-de/patchgate/internal/squidconf"
	"github.com/fromix-de/patchgate/internal/store"
)

// DirectiveSource supplies additional Squid directives, for example from
// modules.
type DirectiveSource func(ctx context.Context) ([]string, error)

// OptionSource returns the current options of the generated configuration.
// They change at runtime, for example when TLS inspection is switched.
type OptionSource func() squidconf.Options

// Restarter restarts Squid. resetCertDB empties the cache of generated host
// certificates.
type Restarter func(ctx context.Context, resetCertDB bool) error

// ErrNoRestarter is returned by Restart when no Restarter is configured.
var ErrNoRestarter = errors.New("squid cannot be restarted from here")

// errRestartFailed marks errors of a Squid restart, so that they are
// recorded as their own system event.
var errRestartFailed = errors.New("restart failed")

// Status describes the outcome of the most recent apply.
type Status struct {
	LastApplied time.Time
	LastError   string
	ErrorAt     time.Time
}

// Applier serialises all policy changes.
type Applier struct {
	store      *store.Store
	writer     *squidconf.Writer
	layout     squidconf.Layout
	options    OptionSource
	directives DirectiveSource
	restart    Restarter
	logger     *slog.Logger
	now        func() time.Time

	mu     sync.Mutex
	status Status
	// applied is the listener Squid runs with; nil until the first
	// successful apply and after a failed restart.
	applied *squidconf.Listener
}

// NewApplier creates an Applier. restart may be nil; then a changed proxy
// port is activated with a reconfigure like every other change.
func NewApplier(db *store.Store, writer *squidconf.Writer, layout squidconf.Layout, options OptionSource,
	directives DirectiveSource, restart Restarter, logger *slog.Logger) *Applier {
	return &Applier{store: db, writer: writer, layout: layout, options: options, directives: directives,
		restart: restart, logger: logger, now: time.Now}
}

// Change runs mutate in a transaction, regenerates the Squid configuration
// from the resulting state and commits only if Squid accepts it. If Squid
// accepts the files but can not reload them, the change is committed and
// the reload error is returned and recorded in Status.
func (a *Applier) Change(ctx context.Context, mutate func(store.Queries) error) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	filesWritten := false
	var applyErr error
	err := a.store.InTx(ctx, func(q store.Queries) error {
		if err := mutate(q); err != nil {
			return err
		}
		filesWritten, applyErr = a.applyFrom(ctx, q)
		if errors.Is(applyErr, squidconf.ErrReconfigure) {
			return nil
		}
		return applyErr
	})
	if err != nil && filesWritten {
		// The commit failed after new files were installed: bring the files
		// back in line with the database state that is actually stored.
		return errors.Join(err, a.resync(ctx))
	}
	if applyErr != nil {
		a.recordError(ctx, applyErr)
		return applyErr
	}
	if err != nil {
		return err
	}
	a.recordSuccess()
	return nil
}

func (a *Applier) resync(ctx context.Context) error {
	var applyErr error
	err := a.store.InTx(ctx, func(q store.Queries) error {
		_, applyErr = a.applyFrom(ctx, q)
		return applyErr
	})
	if applyErr != nil {
		a.recordError(ctx, applyErr)
	}
	return err
}

// Sync regenerates the configuration from the current database state. It is
// used at startup and when rules expire.
func (a *Applier) Sync(ctx context.Context) error {
	return a.Change(ctx, func(store.Queries) error { return nil })
}

// Restart restarts Squid with the current configuration, for example after
// the CA certificate it signs with was replaced.
func (a *Applier) Restart(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.restart == nil {
		return ErrNoRestarter
	}
	listener := a.options().Listener()
	if err := a.restart(ctx, listener.TLSInspection); err != nil {
		err = fmt.Errorf("%w: %w", errRestartFailed, err)
		a.applied = nil
		a.recordError(ctx, err)
		return err
	}
	a.applied = &listener
	a.recordSuccess()
	return nil
}

// Status returns the outcome of the most recent apply.
func (a *Applier) Status() Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.status
}

// applyFrom renders the policy visible to q and installs it. It reports
// whether new files were installed.
func (a *Applier) applyFrom(ctx context.Context, q store.Queries) (bool, error) {
	policy, err := q.LoadPolicy(ctx, a.now())
	if err != nil {
		return false, err
	}
	directives, err := a.directives(ctx)
	if err != nil {
		return false, err
	}
	options := a.options()
	files, err := squidconf.Render(policy, a.layout, options, directives)
	if err != nil {
		return false, err
	}
	listener := options.Listener()
	var changed bool
	if a.needsRestart(listener) {
		changed, err = a.writer.ApplyWith(ctx, files, func(ctx context.Context) error {
			if err := a.restart(ctx, listener.TLSInspection); err != nil {
				return fmt.Errorf("%w: %w", errRestartFailed, err)
			}
			return nil
		})
	} else {
		changed, err = a.writer.Apply(ctx, files)
	}
	switch {
	case errors.Is(err, squidconf.ErrReconfigure):
		// Installed but not activated: the port Squid runs with is unknown.
		a.applied = nil
	case err != nil:
		// Nothing installed: Squid keeps running as before.
	default:
		if changed {
			a.logger.Info("squid configuration applied", "files", len(files))
			if a.needsRestart(listener) {
				a.logger.Info("squid restarted for a changed proxy port", "listen", listener.Listen,
					"tls_inspection", listener.TLSInspection)
			}
		}
		a.applied = &listener
	}
	return changed, err
}

// needsRestart reports whether Squid must be restarted instead of
// reconfigured: the proxy port changed, or it is unknown which port Squid
// runs with.
func (a *Applier) needsRestart(listener squidconf.Listener) bool {
	return a.restart != nil && (a.applied == nil || *a.applied != listener)
}

// recordError keeps err as the current status and stores it as a system
// event for the daily notification.
func (a *Applier) recordError(ctx context.Context, err error) {
	a.logger.Error("applying squid configuration failed", "error", err)
	a.status.LastError = err.Error()
	a.status.ErrorAt = a.now()
	kind := store.EventSquidConfig
	if errors.Is(err, errRestartFailed) {
		kind = store.EventSquidRestart
	}
	// The event is stored even if the request that caused it was cancelled.
	if recordErr := a.store.Q().RecordSystemEvent(context.WithoutCancel(ctx), kind, err.Error(), a.status.ErrorAt); recordErr != nil {
		a.logger.Error("recording the system event failed", "kind", kind, "error", recordErr)
	}
}

func (a *Applier) recordSuccess() {
	a.status.LastApplied = a.now()
	a.status.LastError = ""
	a.status.ErrorAt = time.Time{}
}
