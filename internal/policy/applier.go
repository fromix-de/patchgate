// Package policy applies database changes to Squid. A change is committed
// to the database only if Squid accepts the resulting configuration.
package policy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/fromix-de/libgate/activate"
	"github.com/fromix-de/libgate/firewall"
	"github.com/fromix-de/libgate/gatectl"
	"github.com/fromix-de/patchgate/internal/config"
	"github.com/fromix-de/patchgate/internal/squidconf"
	"github.com/fromix-de/patchgate/internal/store"
)

// OptionSource returns the current options of the generated configuration.
// They change at runtime, for example when TLS inspection is switched.
type OptionSource func() squidconf.Options

// Restarter restarts Squid with the given proxy port. With TLS inspection it
// empties the cache of generated host certificates.
type Restarter func(ctx context.Context, listener squidconf.Listener) error

// ErrNoRestarter is returned by Restart when no Restarter is configured.
var ErrNoRestarter = errors.New("squid cannot be restarted from here")

// errRestartFailed marks errors of a Squid restart, so that they are
// recorded as their own system event.
var errRestartFailed = errors.New("restart failed")

// Status describes the outcome of the most recent apply.
type Status = activate.Status

// Applier serialises all policy changes.
type Applier struct {
	*activate.Applier[store.Queries]
	// Firewall lets the packet filter follow the policy. It is nil without
	// one and must not change after the first apply.
	Firewall *firewall.Client

	store   *store.Store
	writer  *squidconf.Writer
	layout  squidconf.Layout
	options OptionSource
	restart Restarter
	logger  *slog.Logger
	// applied is the listener Squid runs with; nil until the first
	// successful apply and after a failed restart. The embedded Applier
	// serialises the access.
	applied *squidconf.Listener

	saveListen func(listen string) error
	listenMu   sync.Mutex
	unsaved    string // moved proxy port that could not be stored
	unsavedAt  time.Time
}

// UseListen sets how the setting of the proxy port is stored. It must be
// called before the first change.
func (a *Applier) UseListen(save func(listen string) error) { a.saveListen = save }

// listenRetry is how often storing a moved proxy port is tried again, and
// lockWait how long a change waits for gatectl, which holds the lock until
// Squid has restarted (at most two minutes).
const (
	listenRetry = 10 * time.Minute
	lockWait    = 150 * time.Second
)

// adoptListen takes over the proxy port that gatectl moved to the address of
// the internal card, before the file is written again. Squid already runs
// with it, so it is not restarted once more. If the setting can not be
// stored, the port is returned nevertheless with unsaved set: the generated
// file keeps the address and the mark, and rules can still be changed.
func (a *Applier) adoptListen(ctx context.Context, q store.Queries) (listen string, unsaved bool, err error) {
	listen = a.options().Listen
	if a.saveListen == nil {
		return listen, false, nil
	}
	moved, found, err := a.movedListen()
	if err != nil || !found {
		return listen, false, err
	}
	if a.applied != nil {
		a.applied.Listen = moved
	}
	if moved == listen {
		return listen, false, nil
	}
	if err := a.saveListen(moved); err != nil {
		a.listenFailed(ctx, q, moved, err)
		return moved, true, nil
	}
	a.logger.Info("proxy address taken over from the network configuration", "listen", moved, "previous", listen)
	return moved, false, nil
}

// listenFailed reports a proxy port that could not be stored, once per port
// and interval.
func (a *Applier) listenFailed(ctx context.Context, q store.Queries, listen string, cause error) {
	if !a.listenDue(listen) {
		return
	}
	a.listenMu.Lock()
	a.unsaved, a.unsavedAt = listen, time.Now()
	a.listenMu.Unlock()
	text := fmt.Sprintf("take over proxy address %s: %v", listen, cause)
	a.logger.Error("the moved proxy address is used, but not stored in the settings", "listen", listen, "error", cause)
	if err := q.RecordSystemEvent(ctx, store.EventSquidConfig, text, time.Now()); err != nil {
		a.logger.Error("recording the system event failed", "kind", store.EventSquidConfig, "error", err)
	}
}

// listenDue reports whether storing the port is to be tried (again).
func (a *Applier) listenDue(listen string) bool {
	a.listenMu.Lock()
	defer a.listenMu.Unlock()
	return a.unsaved != listen || time.Since(a.unsavedAt) >= listenRetry
}

func (a *Applier) movedListen() (string, bool, error) {
	data, err := os.ReadFile(a.layout.ConfFile)
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	listen, moved := squidconf.MovedListen(string(data))
	return listen, moved, nil
}

// CheckListen brings the setting of the proxy port in line after a change
// of the network configuration, also after one that was taken back.
func (a *Applier) CheckListen(ctx context.Context) error {
	if a.saveListen == nil {
		return nil
	}
	if listen, moved, err := a.movedListen(); err != nil || !moved || !a.listenDue(listen) {
		return err
	}
	return a.Sync(ctx)
}

// CheckFirewall passes the current destinations to the packet filter if they
// changed, and otherwise at intervals.
func (a *Applier) CheckFirewall(ctx context.Context) error {
	policy, err := a.store.Q().LoadPolicy(ctx, time.Now())
	if err != nil {
		return err
	}
	a.allow(ctx, a.store.Q(), policy, a.options().Parent)
	return nil
}

// allow passes the destinations to the packet filter.
func (a *Applier) allow(ctx context.Context, q store.Queries, policy store.Policy, parent config.ParentProxy) {
	if proxy := squidconf.Outgoing(policy, parent); proxy.Ports != "" {
		a.Firewall.Allow(ctx, q.Queries, gatectl.Outbound{Proxy: proxy})
	}
}

// NewApplier creates an Applier. restart may be nil; then a changed proxy
// port is activated with a reconfigure like every other change.
func NewApplier(db *store.Store, writer *squidconf.Writer, layout squidconf.Layout, options OptionSource,
	restart Restarter, logger *slog.Logger) *Applier {
	a := &Applier{store: db, writer: writer, layout: layout, options: options,
		restart: restart, logger: logger}
	a.Applier = activate.NewApplier(activate.Config[store.Queries]{InTx: db.InTx, Install: a.applyFrom,
		NotActivated: squidconf.ErrReconfigure, Event: event, Record: db.Store.Q().RecordSystemEvent, Logger: logger})
	return a
}

// Restart restarts Squid with the current configuration, for example after
// the CA certificate it signs with was replaced.
func (a *Applier) Restart(ctx context.Context) error {
	if a.restart == nil {
		return ErrNoRestarter
	}
	return a.Run(ctx, func(ctx context.Context) error {
		listener := a.options().Listener()
		if err := a.restart(ctx, listener); err != nil {
			a.applied = nil
			return fmt.Errorf("%w: %w", errRestartFailed, err)
		}
		a.applied = &listener
		return nil
	})
}

// applyFrom renders the policy visible to q and installs it. It reports
// whether new files were installed.
func (a *Applier) applyFrom(ctx context.Context, q store.Queries) (bool, error) {
	policy, err := q.LoadPolicy(ctx, time.Now())
	if err != nil {
		return false, err
	}
	// gatectl may write the proxy port into the same file.
	unlock, err := gatectl.LockDir(filepath.Dir(a.layout.ConfFile), lockWait)
	if err != nil {
		return false, err
	}
	defer unlock()
	listen, unsaved, err := a.adoptListen(ctx, q)
	if err != nil {
		return false, err
	}
	options := a.options()
	options.Listen = listen
	files, err := squidconf.Render(policy, a.layout, options)
	if err != nil {
		return false, err
	}
	if unsaved {
		squidconf.MarkListen(files, a.layout)
	}
	listener := options.Listener()
	var changed bool
	if a.needsRestart(listener) {
		changed, err = a.writer.ApplyWith(ctx, files, func(ctx context.Context) error {
			if err := a.restart(ctx, listener); err != nil {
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
	if err == nil || errors.Is(err, squidconf.ErrReconfigure) {
		a.allow(ctx, q, policy, options.Parent)
	}
	return changed, err
}

// needsRestart reports whether Squid must be restarted instead of
// reconfigured: the proxy port changed, or it is unknown which port Squid
// runs with.
func (a *Applier) needsRestart(listener squidconf.Listener) bool {
	return a.restart != nil && (a.applied == nil || *a.applied != listener)
}

// event returns the kind of the system event of a failure.
func event(err error) string {
	if errors.Is(err, errRestartFailed) {
		return store.EventSquidRestart
	}
	return store.EventSquidConfig
}
