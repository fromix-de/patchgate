package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path"
	"sync"
	"time"

	"github.com/fromix-de/patchgate/internal/backup"
	"github.com/fromix-de/patchgate/internal/config"
	"github.com/fromix-de/patchgate/internal/dnsptr"
	"github.com/fromix-de/patchgate/internal/entitlement"
	"github.com/fromix-de/patchgate/internal/events"
	"github.com/fromix-de/patchgate/internal/i18n"
	"github.com/fromix-de/patchgate/internal/ingest"
	"github.com/fromix-de/patchgate/internal/jobs"
	"github.com/fromix-de/patchgate/internal/logtail"
	"github.com/fromix-de/patchgate/internal/module"
	"github.com/fromix-de/patchgate/internal/notify"
	"github.com/fromix-de/patchgate/internal/policy"
	"github.com/fromix-de/patchgate/internal/presets"
	"github.com/fromix-de/patchgate/internal/sandbox"
	"github.com/fromix-de/patchgate/internal/settings"
	"github.com/fromix-de/patchgate/internal/squidconf"
	"github.com/fromix-de/patchgate/internal/store"
	"github.com/fromix-de/patchgate/internal/tlscert"
	"github.com/fromix-de/patchgate/internal/web"
)

// maxLogoBytes limits the size of the branding logo.
const maxLogoBytes = 512 << 10

// allowedLogoTypes are raster formats; SVG is excluded because it can carry
// scripts.
var allowedLogoTypes = map[string]bool{"image/png": true, "image/jpeg": true, "image/gif": true, "image/webp": true}

// application wires all components together.
type application struct {
	cfg      config.Config
	live     *settings.Live
	logger   *slog.Logger
	store    *store.Store
	applier  *policy.Applier
	notifier *notify.Service
	backups  *backup.Service
	certs    *tlscert.Client
	gate     *tlscert.Gate
	modules  *module.Set
	ingester *ingest.Ingester
	ptr      *ingest.PTRWorker
	web      *webServer
}

func newApplication(ctx context.Context, cfg config.Config, logger *slog.Logger) (*application, error) {
	app := &application{cfg: cfg, logger: logger}
	db, err := store.Open(ctx, cfg.Database.Path, cfg.Database.BusyTimeout)
	if err != nil {
		return nil, err
	}
	app.store = db
	if err := app.build(ctx); err != nil {
		return nil, errors.Join(err, app.close())
	}
	return app, nil
}

func (a *application) build(ctx context.Context) error {
	live, created, err := settings.Load(a.cfg)
	if err != nil {
		return err
	}
	if created {
		a.logger.Info("settings file created from config.yaml", "path", a.cfg.SettingsFile)
	}
	a.live = live
	// cfg holds config.yaml with the settings file applied, as it was at
	// startup. Values that can change at runtime are read from live.
	cfg := live.Config()
	if err := presets.SeedOnce(ctx, a.store, cfg.Presets.SeedFile, time.Now()); err != nil {
		return err
	}
	seedPorts := make([]store.Port, 0, len(cfg.Ports.Seed))
	for _, seed := range cfg.Ports.Seed {
		seedPorts = append(seedPorts, store.Port{Port: seed.Port, Protocol: seed.Protocol, Note: seed.Note})
	}
	if err := a.store.SeedPortsOnce(ctx, seedPorts); err != nil {
		return err
	}
	catalog, err := i18n.Load(cfg.UI.LocalesDir, cfg.UI.DefaultLanguage)
	if err != nil {
		return err
	}
	logo, err := loadLogo(cfg.Product.LogoPath)
	if err != nil {
		return err
	}
	csrf, err := web.NewCSRF()
	if err != nil {
		return err
	}
	auth, err := web.NewAuthenticator(a.store, cfg.Auth.CacheTTL, cfg.Auth.FailureDelay,
		cfg.Auth.MaxConcurrentChecks, cfg.Auth.BcryptCost)
	if err != nil {
		return err
	}

	// The certificates can be prepared before TLS inspection is enabled.
	// TLS inspection takes effect when it is switched on and the
	// certificate of the selected mode is usable.
	a.certs = tlscert.NewClient(cfg.Squid.Doas, cfg.TLS.Helper, cfg.Path)
	gate := tlscert.NewGate(a.certs, func() tlscert.Switch {
		values := live.Values()
		return tlscert.Switch{Enabled: values.TLS.Enabled, Mode: values.TLS.Mode, Listen: values.Proxy.Listen}
	})
	a.gate = gate

	var applier *policy.Applier
	renderer, err := web.NewRenderer(web.RendererSettings{
		Live: live, HasLogo: len(logo) > 0, TLSActive: gate.Active, Version: version,
	}, catalog, csrf, func() policy.Status { return applier.Status() }, a.logger)
	if err != nil {
		return err
	}
	a.modules, err = module.Load(cfg.Modules, module.Env{
		Logger: a.logger, Store: a.store, Entitlements: entitlement.Unlimited{}, Pages: renderer,
	})
	if err != nil {
		return err
	}
	for _, translations := range a.modules.Translations() {
		if err := catalog.Merge(translations); err != nil {
			return err
		}
	}

	layout := squidconf.Layout{ConfFile: cfg.ConfFilePath(), WhitelistDir: path.Clean(cfg.Squid.WhitelistDir)}
	controller := squidconf.DoasController{Doas: cfg.Squid.Doas, Squid: cfg.Squid.Binary,
		MainConfig: cfg.Squid.MainConfig, Timeout: cfg.Squid.CommandTimeout}
	options := func() squidconf.Options { return squidconf.NewOptions(live.Config(), gate.Active()) }
	restart := func(ctx context.Context, resetCertDB bool) error {
		_, err := a.certs.Restart(ctx, resetCertDB)
		return err
	}
	applier = policy.NewApplier(a.store, squidconf.NewWriter(layout, controller), layout, options,
		a.modules.SquidDirectives, restart, a.logger)
	a.applier = applier

	hostname, err := os.Hostname()
	if err != nil {
		a.logger.Warn("host name unknown, using localhost in notification e-mails", "error", err)
		hostname = "localhost"
	}
	a.notifier = &notify.Service{
		Store: a.store, Live: live, Catalog: catalog, Hostname: hostname, Logger: a.logger, Now: time.Now,
		Mailer: notify.SMTP{Addr: cfg.Mail.SMTP, Timeout: cfg.Mail.Timeout, Hello: hostname},
	}
	a.backups = &backup.Service{Store: a.store, Live: live, Dir: cfg.Database.BackupDir, Logger: a.logger, Now: time.Now}

	broker := events.NewBroker[[]ingest.View](cfg.HTTP.MaxEventStreams)
	resolver := func() dnsptr.Resolver {
		return dnsptr.Resolver{Server: live.Config().DNS.Resolver, Timeout: cfg.DNS.Timeout}
	}
	a.ptr = ingest.NewPTRWorker(resolver, a.store,
		ingest.PTRSettings{MinTTL: cfg.DNS.MinTTL, MaxTTL: cfg.DNS.MaxTTL, NegativeTTL: cfg.DNS.NegativeTTL, QueueSize: cfg.DNS.QueueSize},
		a.logger)
	tailer := &logtail.Tailer{Path: cfg.Squid.AccessLog, PollInterval: cfg.Logs.PollInterval,
		MaxLineBytes: cfg.Logs.MaxLineBytes, Logger: a.logger}
	a.ingester = ingest.New(a.store, tailer, broker, a.ptr, a.modules.ObserveLog, ingest.Settings{
		AutoCreateClients: func() bool { return live.Config().Clients.AutoCreate }, BatchSize: cfg.Logs.BatchSize,
		BatchInterval: cfg.Logs.BatchInterval, StartAtEnd: !cfg.Logs.ReadExistingOnFirstRun,
	}, a.logger)

	httpServer := &http.Server{
		ReadHeaderTimeout: cfg.HTTP.ReadHeaderTimeout,
		ReadTimeout:       cfg.HTTP.ReadTimeout,
		WriteTimeout:      cfg.HTTP.WriteTimeout,
		IdleTimeout:       cfg.HTTP.IdleTimeout,
		ErrorLog:          slog.NewLogLogger(a.logger.Handler(), slog.LevelWarn),
	}
	var webCerts *tlscert.WebStore
	if cfg.HTTP.TLS {
		certificate, err := a.webCertificate(cfg, hostname)
		if err != nil {
			return err
		}
		webCerts = tlscert.NewWebStore(cfg.HTTP.CertFile, cfg.HTTP.KeyFile, certificate)
		httpServer.TLSConfig = webCerts.TLSConfig()
	}
	a.web = newWebServer(httpServer, cfg.HTTP.TLS, cfg.HTTP.ShutdownTimeout, a.logger)

	server := web.NewServer(web.Deps{
		Config: cfg, Live: live, Certificates: a.certs, WebCertificates: webCerts, TLS: gate, Store: a.store, Applier: applier, Notifier: a.notifier, Backups: a.backups, Catalog: catalog, Broker: broker, PTR: a.ptr,
		Modules: a.modules, Renderer: renderer, Auth: auth, CSRF: csrf, Logo: logo, Logger: a.logger, Listener: a.web,
		Version: version, Hostname: hostname,
	})
	httpServer.RegisterOnShutdown(server.CloseStreams)
	handler, err := server.Handler()
	if err != nil {
		return err
	}
	httpServer.Handler = handler
	return a.startup(cfg.HTTP.Listen)
}

// webCertificate loads the certificate of the web interface or creates a
// self-signed one for the host name and the addresses of this system.
func (a *application) webCertificate(cfg config.Config, hostname string) (tls.Certificate, error) {
	addresses := []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}
	interfaceAddresses, err := net.InterfaceAddrs()
	if err != nil {
		a.logger.Warn("interface addresses unknown, certificate covers loopback only", "error", err)
	}
	for _, address := range interfaceAddresses {
		if network, ok := address.(*net.IPNet); ok && !network.IP.IsLoopback() && !network.IP.IsLinkLocalUnicast() {
			addresses = append(addresses, network.IP)
		}
	}
	certificate, created, err := tlscert.WebCertificate(cfg.HTTP.CertFile, cfg.HTTP.KeyFile,
		[]string{hostname, "localhost"}, addresses, time.Now())
	if err != nil {
		return tls.Certificate{}, err
	}
	if created {
		a.logger.Info("self-signed web interface certificate created", "path", cfg.HTTP.CertFile)
	}
	return certificate, nil
}

// startup opens the listener and sandboxes the process. Nothing that needs
// additional file system access may run after this point. The current
// policy is applied by the first run of the tls-status job, in the
// background, because it may restart Squid.
func (a *application) startup(listen string) error {
	if err := a.web.Listen(listen); err != nil {
		return err
	}
	if !a.cfg.Sandbox.Enabled {
		a.logger.Warn("sandbox disabled by configuration")
		return nil
	}
	if !sandbox.Supported() {
		a.logger.Info("pledge/unveil not available on this operating system")
	}
	return sandbox.Apply(a.sandboxPaths())
}

func (a *application) sandboxPaths() []sandbox.Path {
	cfg := a.cfg
	paths := []sandbox.Path{
		{Path: path.Dir(cfg.Database.Path), Permissions: "rwc"},
		{Path: cfg.Squid.AccessLog, Permissions: "r"},
		{Path: cfg.Squid.ConfDir, Permissions: "rwc"},
		{Path: cfg.Squid.WhitelistDir, Permissions: "rwc"},
		{Path: cfg.Squid.Doas, Permissions: "x"},
		{Path: os.DevNull, Permissions: "rw"},
		// The settings file is replaced through a temporary file in its
		// own directory; config.yaml is only read (for the backup).
		{Path: path.Dir(cfg.SettingsFile), Permissions: "rwc"},
		{Path: cfg.Path, Permissions: "r"},
		{Path: cfg.TLS.Helper, Permissions: "x"},
	}
	// A missing directory cannot be unveiled; the nightly backup then
	// reports the missing directory instead of stopping the service.
	if _, err := os.Stat(cfg.Database.BackupDir); err == nil {
		paths = append(paths, sandbox.Path{Path: cfg.Database.BackupDir, Permissions: "rwc"})
	}
	if cfg.HTTP.TLS {
		// The certificate of the web interface is replaced at runtime.
		paths = append(paths, sandbox.Path{Path: path.Dir(cfg.HTTP.CertFile), Permissions: "rwc"},
			sandbox.Path{Path: path.Dir(cfg.HTTP.KeyFile), Permissions: "rwc"})
	}
	return append(paths, a.modules.SandboxPaths()...)
}

// backupCheckInterval is how often the nightly backup checks whether its
// time of day has passed.
const backupCheckInterval = time.Minute

// anomalyCheckInterval is how often the indicators are evaluated to end
// acknowledgements of hosts that are no longer flagged. The indicators work
// on hourly statistics, so a shorter interval gains little.
const anomalyCheckInterval = 15 * time.Minute

// run starts all background workers and the HTTP server and blocks until
// ctx is cancelled or a component fails. A task that finishes without error
// (for example the module runner when no module has a background task) does
// not stop the others.
func (a *application) run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	tasks := map[string]func(context.Context) error{
		"ingest":  a.ingester.Run,
		"ptr":     a.ptr.Run,
		"modules": a.modules.RunAll,
		"expiry": func(ctx context.Context) error {
			return jobs.Every(ctx, a.cfg.Rules.ExpiryCheckInterval, a.logger, "expiry", jobs.ExpireRules(a.store, a.applier, a.logger))
		},
		"retention": func(ctx context.Context) error {
			retention := func() time.Duration { return time.Duration(a.live.Config().Logs.RetentionDays) * 24 * time.Hour }
			return jobs.Every(ctx, a.cfg.Logs.RetentionInterval, a.logger, "retention", jobs.PruneLogs(a.store, retention, a.logger))
		},
		"tls-status": func(ctx context.Context) error {
			return jobs.Every(ctx, a.cfg.TLS.StatusInterval, a.logger, "tls-status", jobs.RefreshTLSStatus(a.certs, a.gate, a.applier, a.store,
				func() int { return a.live.Values().Anomalies.Certificate.WarnDays }))
		},
		"stats-retention": func(ctx context.Context) error {
			retention := func() time.Duration { return time.Duration(a.live.Config().Stats.RetentionDays) * 24 * time.Hour }
			return jobs.Every(ctx, a.cfg.Stats.RetentionInterval, a.logger, "stats-retention", jobs.PruneStats(a.store, retention, a.logger))
		},
		"anomaly-reactions": func(ctx context.Context) error {
			return jobs.Every(ctx, anomalyCheckInterval, a.logger, "anomaly-reactions", jobs.SettleAnomalyReactions(a.store, a.live))
		},
		"notify": func(ctx context.Context) error {
			return jobs.Every(ctx, a.cfg.Mail.CheckInterval, a.logger, "notify", a.notifier.Run)
		},
		"backup": func(ctx context.Context) error {
			return jobs.Every(ctx, backupCheckInterval, a.logger, "backup", a.backups.Run)
		},
		"http": a.web.Run,
	}
	var group sync.WaitGroup
	errs := make(chan error, len(tasks))
	for name, task := range tasks {
		group.Add(1)
		go func() {
			defer group.Done()
			if err := task(ctx); err != nil && !errors.Is(err, context.Canceled) {
				errs <- fmt.Errorf("%s: %w", name, err)
				cancel()
			}
		}()
	}
	group.Wait()
	close(errs)
	var result error
	for err := range errs {
		result = errors.Join(result, err)
	}
	return result
}

func (a *application) close() error {
	return a.store.Close()
}

func loadLogo(logoPath string) ([]byte, error) {
	if logoPath == "" {
		return nil, nil
	}
	info, err := os.Stat(logoPath)
	if err != nil {
		return nil, fmt.Errorf("logo: %w", err)
	}
	if info.Size() > maxLogoBytes {
		return nil, fmt.Errorf("logo %s exceeds %d bytes", logoPath, maxLogoBytes)
	}
	logo, err := os.ReadFile(logoPath)
	if err != nil {
		return nil, fmt.Errorf("logo: %w", err)
	}
	if !allowedLogoTypes[http.DetectContentType(logo)] {
		return nil, fmt.Errorf("logo %s must be a PNG, JPEG, GIF or WebP image", logoPath)
	}
	return logo, nil
}
