package main

import (
	"context"
	"errors"
	"path"
	"time"

	"github.com/fromix-de/libgate/activate"
	"github.com/fromix-de/libgate/config"
	"github.com/fromix-de/libgate/events"
	"github.com/fromix-de/libgate/i18n"
	"github.com/fromix-de/libgate/jobs"
	"github.com/fromix-de/libgate/module"
	corenotify "github.com/fromix-de/libgate/notify"
	"github.com/fromix-de/libgate/sandbox"
	"github.com/fromix-de/libgate/service"
	"github.com/fromix-de/libgate/webui"
	product "github.com/fromix-de/patchgate/internal/config"
	"github.com/fromix-de/patchgate/internal/ingest"
	productjobs "github.com/fromix-de/patchgate/internal/jobs"
	"github.com/fromix-de/patchgate/internal/locales"
	"github.com/fromix-de/patchgate/internal/notify"
	"github.com/fromix-de/patchgate/internal/policy"
	"github.com/fromix-de/patchgate/internal/presets"
	"github.com/fromix-de/patchgate/internal/report"
	"github.com/fromix-de/patchgate/internal/settings"
	"github.com/fromix-de/patchgate/internal/shared"
	"github.com/fromix-de/patchgate/internal/squidconf"
	"github.com/fromix-de/patchgate/internal/store"
	"github.com/fromix-de/patchgate/internal/tlscert"
	"github.com/fromix-de/patchgate/internal/web"
)

// program describes patchGate as a service. It is no variable, because the
// linker sets version after the compiler has copied initial values.
func program() service.Product[settings.Values, product.Config, store.Queries] {
	return service.Product[settings.Values, product.Config, store.Queries]{
		Info: product.Product, Version: version, Settings: settings.Format, Open: store.Open, Texts: locales.Load,
		Summary: func(db *store.Store, live *settings.Live) corenotify.Source {
			return notify.Source{Store: db, Live: live}
		},
		Build: build, PolicyActions: report.PolicyActions,
	}
}

// build adds the components of patchGate to s and starts the web interface.
func build(ctx context.Context, s *service.Service, db *store.Store, live *settings.Live) error {
	cfg, catalog, logger := live.Config(), s.Catalog, s.Logger
	if err := seed(ctx, cfg, db); err != nil {
		return err
	}

	// The certificates can be prepared before TLS inspection is enabled.
	// TLS inspection takes effect when it is switched on and the
	// certificate of the selected mode is usable.
	certs := tlscert.NewClient(tlscert.Doas(cfg.Squid.Doas, cfg.TLS.Helper), cfg.Path)
	gate := tlscert.NewGate(certs, func() tlscert.Switch {
		values := live.Values()
		return tlscert.Switch{Enabled: values.TLS.Enabled, Mode: values.TLS.Mode, Listen: values.Proxy.Listen}
	})
	var applier *policy.Applier
	err := s.Load(web.Product(gate.Active), func() activate.Status { return applier.Status() }, module.Env{
		ParentProxy: func() (string, int) {
			parent := live.Values().Proxy.Parent
			return parent.Address, parent.Port
		},
		RequestLog: &module.RequestLog{
			LabelKey: "proxy.log_requests", HintKey: "proxy.log_requests_hint",
			Forwarded:    func() bool { return live.Values().Proxy.AccessLogSyslog },
			SetForwarded: func(ctx context.Context, on bool) error { return forwardRequests(ctx, live, catalog, applier, on) },
		},
	})
	if err != nil {
		return err
	}

	layout := squidconf.Layout{ConfFile: cfg.ConfFilePath(), WhitelistDir: path.Clean(cfg.Squid.WhitelistDir)}
	controller := squidconf.DoasController{Doas: cfg.Squid.Doas, Squid: cfg.Squid.Binary,
		MainConfig: cfg.Squid.MainConfig, Timeout: cfg.Squid.CommandTimeout}
	options := func() squidconf.Options {
		return squidconf.NewOptions(live.Config(), gate.Active(), locales.Texts(catalog))
	}
	restart := func(ctx context.Context, listener squidconf.Listener) error {
		_, err := certs.Restart(ctx, listener.TLSInspection, listener.Listen)
		return err
	}
	applier = policy.NewApplier(db, squidconf.NewWriter(layout, controller), layout, options, restart, logger)
	applier.Firewall = s.Firewall
	applier.UseListen(func(listen string) error {
		values := live.Values()
		values.Proxy.Listen = listen
		return live.Save(values, catalog.Languages())
	})
	s.Notifier.Alarms = append(s.Notifier.Alarms, applier.Alarms)

	if err := s.Share(ctx, shared.New(db, live, applier, catalog.Languages())); err != nil {
		return err
	}

	broker := events.NewBroker[[]ingest.View](cfg.HTTP.MaxEventStreams)
	accessLog := ingest.New(cfg, db, broker, s.PTR, func() bool { return live.Config().Clients.AutoCreate }, logger)

	s.Background("ingest", accessLog.Run)
	s.Every(cfg.Rules.ExpiryCheckInterval, "expiry", jobs.EndApprovals(db.Q(), applier.Change, "rules",
		store.Queries.CountExpiredRules, store.Queries.DeleteExpiredRules, logger))
	s.Every(cfg.Logs.RetentionInterval, "log-retention", jobs.Prune("access log entries", db.Q().DeleteLogEntriesBefore,
		s.Days(func(cfg config.Base) int { return cfg.Logs.RetentionDays }), logger))
	// The first run applies the current policy, in the background, because it
	// may restart Squid.
	s.Every(cfg.TLS.StatusInterval, "tls-status", productjobs.RefreshTLSStatus(certs, gate, applier, db,
		func() int { return live.Values().Anomalies.Certificate.WarnDays }, &s.Certificates))
	s.Every(listenInterval, "proxy-address", applier.CheckListen)
	s.Every(service.FirewallInterval, "firewall", applier.CheckFirewall)

	create := func(common webui.Deps) service.Web {
		return web.NewServer(web.Deps{Core: common, Live: live, Certificates: certs, TLS: gate, Store: db, Applier: applier, Broker: broker, PTR: s.PTR})
	}
	return s.Start(create,
		sandbox.Path{Path: cfg.Squid.AccessLog, Permissions: "r"},
		sandbox.Path{Path: cfg.Squid.ConfDir, Permissions: "rwc"},
		sandbox.Path{Path: cfg.Squid.WhitelistDir, Permissions: "rwc"},
		sandbox.Path{Path: cfg.Squid.Doas, Permissions: "x"},
		sandbox.Path{Path: cfg.TLS.Helper, Permissions: "x"})
}

// listenInterval is how often patchGate looks for a proxy address moved by a
// change of the network configuration.
const listenInterval = 5 * time.Second

// seed writes the initial presets and ports into a new database.
func seed(ctx context.Context, cfg product.Config, db *store.Store) error {
	if err := presets.SeedOnce(ctx, db, cfg.Presets.SeedFile, time.Now()); err != nil {
		return err
	}
	ports := make([]store.Port, 0, len(cfg.Ports.Seed))
	for _, port := range cfg.Ports.Seed {
		ports = append(ports, store.Port{Port: port.Port, Protocol: port.Protocol, Note: port.Note})
	}
	return db.InTx(ctx, func(q store.Queries) error { return q.SeedPortsOnce(ctx, ports) })
}

// forwardRequests switches whether Squid also sends every request to the log
// host.
func forwardRequests(ctx context.Context, live *settings.Live, catalog *i18n.Catalog, applier *policy.Applier, on bool) error {
	set := func(on bool) error {
		values := live.Values()
		values.Proxy.AccessLogSyslog = on
		return live.Save(values, catalog.Languages())
	}
	if err := set(on); err != nil {
		return err
	}
	if err := applier.Sync(ctx); err != nil {
		// Squid keeps the old state: the setting must say so, or the next
		// attempt would find nothing to do.
		return errors.Join(err, set(!on))
	}
	return nil
}
