// Package web implements the administration interface.
package web

import (
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/fromix-de/patchgate/internal/backup"
	"github.com/fromix-de/patchgate/internal/config"
	"github.com/fromix-de/patchgate/internal/events"
	"github.com/fromix-de/patchgate/internal/i18n"
	"github.com/fromix-de/patchgate/internal/ingest"
	"github.com/fromix-de/patchgate/internal/module"
	"github.com/fromix-de/patchgate/internal/notify"
	"github.com/fromix-de/patchgate/internal/policy"
	"github.com/fromix-de/patchgate/internal/settings"
	"github.com/fromix-de/patchgate/internal/store"
	"github.com/fromix-de/patchgate/internal/tlscert"
)

// Deps are the services used by the web interface.
type Deps struct {
	// Config is config.yaml with the settings applied at startup; Live has
	// the current settings.
	Config       config.Config
	Live         *settings.Live
	Certificates *tlscert.Client
	// WebCertificates is the certificate of the web interface; nil when
	// it is served over plain HTTP.
	WebCertificates *tlscert.WebStore
	// TLS decides whether TLS inspection is in effect.
	TLS      *tlscert.Gate
	Store    *store.Store
	Applier  *policy.Applier
	Notifier *notify.Service
	Backups  *backup.Service
	Catalog  *i18n.Catalog
	Broker   *events.Broker[[]ingest.View]
	PTR      *ingest.PTRWorker
	Modules  *module.Set
	Renderer *Renderer
	Auth     *Authenticator
	CSRF     *CSRF
	Logo     []byte
	Logger   *slog.Logger
	// Listener moves the web interface to a new address; nil applies a
	// changed address at the next start.
	Listener WebListener
	// Version and Hostname identify the system in the PDF report.
	Version  string
	Hostname string
}

// WebListener moves the web interface to another listen address.
type WebListener interface {
	Rebind(listen string) error
}

// Server handles HTTP requests.
type Server struct {
	cfg            config.Config
	live           *settings.Live
	certs          *tlscert.Client
	webCerts       *tlscert.WebStore
	tls            *tlscert.Gate
	store          *store.Store
	applier        *policy.Applier
	notifier       *notify.Service
	backups        *backup.Service
	catalog        *i18n.Catalog
	broker         *events.Broker[[]ingest.View]
	ptr            *ingest.PTRWorker
	modules        *module.Set
	renderer       *Renderer
	auth           *Authenticator
	csrf           *CSRF
	logo           []byte
	logger         *slog.Logger
	listener       WebListener
	version        string
	hostname       string
	realm          string
	trustedProxies map[netip.Addr]struct{}
	now            func() time.Time
	// closing is closed when the HTTP server shuts down, so that event
	// streams end instead of holding the shutdown until its timeout.
	closing   chan struct{}
	closeOnce sync.Once
}

// NewServer creates the server.
func NewServer(deps Deps) *Server {
	trusted := map[netip.Addr]struct{}{}
	for _, proxy := range deps.Config.HTTP.TrustedProxies {
		trusted[netip.MustParseAddr(proxy).Unmap()] = struct{}{}
	}
	return &Server{
		cfg:            deps.Config,
		live:           deps.Live,
		certs:          deps.Certificates,
		webCerts:       deps.WebCertificates,
		tls:            deps.TLS,
		store:          deps.Store,
		applier:        deps.Applier,
		notifier:       deps.Notifier,
		backups:        deps.Backups,
		catalog:        deps.Catalog,
		broker:         deps.Broker,
		ptr:            deps.PTR,
		modules:        deps.Modules,
		renderer:       deps.Renderer,
		auth:           deps.Auth,
		csrf:           deps.CSRF,
		logo:           deps.Logo,
		logger:         deps.Logger,
		listener:       deps.Listener,
		version:        deps.Version,
		hostname:       deps.Hostname,
		realm:          deps.Config.Auth.Realm,
		trustedProxies: trusted,
		now:            time.Now,
		closing:        make(chan struct{}),
	}
}

// CloseStreams ends all open event streams. It is meant for
// http.Server.RegisterOnShutdown; ordinary requests are not affected.
func (s *Server) CloseStreams() {
	s.closeOnce.Do(func() { close(s.closing) })
}

// conf returns the configuration with the current settings.
func (s *Server) conf() config.Config {
	return s.live.Config()
}

// Handler returns the complete HTTP handler with all security middleware.
func (s *Server) Handler() (http.Handler, error) {
	mux := http.NewServeMux()
	if err := s.routes(mux); err != nil {
		return nil, err
	}
	protection := http.NewCrossOriginProtection()
	var handler http.Handler = mux
	handler = s.checkCSRF(handler)
	handler = s.authenticate(handler)
	handler = protection.Handler(handler)
	handler = limitBody(s.conf().HTTP.MaxBodyBytes, s.conf().HTTP.MaxImportBytes, handler)
	return securityHeaders(handler), nil
}

func (s *Server) routes(mux *http.ServeMux) error {
	static, err := fs.Sub(staticFiles, "static")
	if err != nil {
		return err
	}
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	mux.HandleFunc("GET /branding/logo", s.handleLogo)
	mux.HandleFunc("GET /{$}", s.handleOverview)
	mux.HandleFunc("GET /stats", s.handleStats)
	mux.HandleFunc("GET /stats/series", s.handleStatsSeries)
	mux.HandleFunc("POST /rules/{id}/extend", adminOnly(s.handleExtendRule))

	mux.HandleFunc("GET /log", s.handleLog)
	mux.HandleFunc("GET /events", s.handleEvents)
	mux.HandleFunc("GET /approve/{id}", s.handleApproveForm)
	mux.HandleFunc("POST /approve/{id}", adminOnly(s.handleApprove))
	mux.HandleFunc("GET /log/open", s.handleOpen)
	mux.HandleFunc("GET /ignored", s.handleIgnored)
	mux.HandleFunc("POST /ignored/{id}/delete", adminOnly(s.handleDeleteIgnored))
	mux.HandleFunc("POST /anomalies/reactions", adminOnly(s.handleAnomalyReaction))
	mux.HandleFunc("POST /anomalies/reactions/{id}/delete", adminOnly(s.handleDeleteAnomalyReaction))

	mux.HandleFunc("GET /rules", s.handleRules)
	mux.HandleFunc("GET /rules/report.pdf", s.handleRulesReport)
	mux.HandleFunc("POST /rules", adminOnly(s.handleCreateRule))
	mux.HandleFunc("POST /rules/{id}/delete", adminOnly(s.handleDeleteRule))
	mux.HandleFunc("POST /assignments/{id}/delete", adminOnly(s.handleDeleteAssignment))

	mux.HandleFunc("GET /clients", s.handleClients)
	mux.HandleFunc("POST /clients", adminOnly(s.handleCreateClient))
	mux.HandleFunc("GET /clients/{id}", s.handleClient)
	mux.HandleFunc("POST /clients/{id}", adminOnly(s.handleUpdateClient))
	mux.HandleFunc("POST /clients/{id}/delete", adminOnly(s.handleDeleteClient))
	mux.HandleFunc("POST /clients/{id}/ptr", adminOnly(s.handleClientResolve))
	mux.HandleFunc("POST /clients/{id}/groups", adminOnly(s.handleClientGroups))
	mux.HandleFunc("POST /clients/{id}/presets", adminOnly(s.handleClientPresets))
	mux.HandleFunc("POST /clients/bulk", adminOnly(s.handleBulkMembers))
	mux.HandleFunc("POST /groups/bulk", adminOnly(s.handleBulkPresets))
	mux.HandleFunc("POST /clients/{id}/groups/add", adminOnly(s.handleClientAddGroup))
	mux.HandleFunc("POST /clients/{id}/presets/toggle", adminOnly(s.handleClientTogglePreset))

	mux.HandleFunc("GET /groups", s.handleGroups)
	mux.HandleFunc("POST /groups", adminOnly(s.handleCreateGroup))
	mux.HandleFunc("GET /groups/{id}", s.handleGroup)
	mux.HandleFunc("POST /groups/{id}", adminOnly(s.handleUpdateGroup))
	mux.HandleFunc("POST /groups/{id}/delete", adminOnly(s.handleDeleteGroup))
	mux.HandleFunc("POST /groups/{id}/members", adminOnly(s.handleAddMember))
	mux.HandleFunc("POST /groups/{id}/members/{client}/delete", adminOnly(s.handleRemoveMember))
	mux.HandleFunc("POST /groups/{id}/presets", adminOnly(s.handleGroupPresets))
	mux.HandleFunc("POST /groups/{id}/presets/toggle", adminOnly(s.handleGroupTogglePreset))

	mux.HandleFunc("GET /presets", s.handlePresets)
	mux.HandleFunc("POST /presets", adminOnly(s.handleCreatePreset))
	mux.HandleFunc("GET /presets/export", s.handleExportPresets)
	mux.HandleFunc("POST /presets/import", adminOnly(s.handleImportPresets))
	mux.HandleFunc("GET /presets/{id}", s.handlePreset)
	mux.HandleFunc("POST /presets/{id}", adminOnly(s.handleUpdatePreset))
	mux.HandleFunc("POST /presets/{id}/delete", adminOnly(s.handleDeletePreset))
	mux.HandleFunc("POST /presets/{id}/rules", adminOnly(s.handleAddPresetRule))
	mux.HandleFunc("POST /presets/{id}/rules/{rule}/delete", adminOnly(s.handleDeletePresetRule))
	mux.HandleFunc("POST /presets/{preset}/assign", adminOnly(s.handleAssignPreset))

	mux.HandleFunc("GET /users", adminOnly(s.handleUsers))
	mux.HandleFunc("POST /users", adminOnly(s.handleCreateUser))
	mux.HandleFunc("POST /users/{id}", adminOnly(s.handleUpdateUser))
	mux.HandleFunc("POST /users/{id}/delete", adminOnly(s.handleDeleteUser))
	mux.HandleFunc("GET /account", s.handleAccount)
	mux.HandleFunc("POST /account", s.handleUpdateAccount)

	mux.HandleFunc("GET /audit", s.handleAudit)

	mux.HandleFunc("GET /settings", adminOnly(s.handleSettings))
	mux.HandleFunc("POST /settings/{tab}", adminOnly(s.handleSaveSettings))
	mux.HandleFunc("POST /settings/certificate/{action}", adminOnly(s.handleCertificate))
	mux.HandleFunc("POST /settings/notifications/{action}", adminOnly(s.handleNotification))
	mux.HandleFunc("GET /settings/certificate/csr", adminOnly(s.handleDownloadCSR))
	mux.HandleFunc("POST /settings/web/certificate/{action}", adminOnly(s.handleWebCertificate))
	mux.HandleFunc("GET /settings/web/certificate/csr", adminOnly(s.handleDownloadWebCSR))
	mux.HandleFunc("GET /tls/ca.pem", s.handleDownloadCA)
	mux.HandleFunc("GET /tls/ca.crt", s.handleDownloadCA)
	mux.HandleFunc("POST /settings/backup", adminOnly(s.handleBackup))
	mux.HandleFunc("POST /settings/backup/schedule", adminOnly(s.handleBackupSchedule))
	mux.HandleFunc("GET /settings/backup/files/{name}", adminOnly(s.handleBackupFile))

	mux.HandleFunc("GET /ports", s.handlePorts)
	mux.HandleFunc("GET /tls", s.handleTLS)
	mux.HandleFunc("POST /settings/tls/listen", adminOnly(s.handleProxyListen))
	mux.HandleFunc("POST /settings/tls/enable", adminOnly(s.handleTLSEnable))
	mux.HandleFunc("POST /tls/ports", adminOnly(s.handlePutPort))
	mux.HandleFunc("POST /tls/ports/{port}/delete", adminOnly(s.handleDeletePort))
	mux.HandleFunc("POST /tls/exceptions", adminOnly(s.handleAddTLSException))
	mux.HandleFunc("POST /tls/exceptions/{id}/delete", adminOnly(s.handleDeleteTLSException))
	mux.HandleFunc("POST /clients/{id}/tls", adminOnly(s.handleClientTLSMode))
	mux.HandleFunc("POST /groups/{id}/tls", adminOnly(s.handleTLSSwitch("group")))
	mux.HandleFunc("POST /presets/{id}/tls", adminOnly(s.handlePresetTLSMode))

	s.moduleRoutes(mux)
	return nil
}

// moduleRoutes mounts module routes below /modules/<name>/ and adds their
// navigation entries.
func (s *Server) moduleRoutes(mux *http.ServeMux) {
	var nav []NavItem
	for _, provided := range s.modules.Routes() {
		for _, route := range provided.Routes {
			path := "/modules/" + provided.Module + "/" + route.Path
			pattern := path
			if route.Path == "" {
				pattern += "{$}"
			}
			handler := route.Handler.ServeHTTP
			if route.AdminOnly || route.Method != http.MethodGet {
				handler = adminOnly(handler)
			}
			mux.HandleFunc(route.Method+" "+pattern, handler)
			if route.NavLabelKey != "" {
				nav = append(nav, NavItem{Path: path, LabelKey: route.NavLabelKey})
			}
		}
	}
	s.renderer.AddModuleNav(nav)
}

func (s *Server) handleLogo(w http.ResponseWriter, r *http.Request) {
	if len(s.logo) == 0 {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", http.DetectContentType(s.logo))
	w.Header().Set("Cache-Control", "private, max-age=3600")
	if _, err := w.Write(s.logo); err != nil {
		s.logger.Debug("writing logo failed", "error", err)
	}
}
