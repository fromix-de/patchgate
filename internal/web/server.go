// Package web is the web interface of patchGate on top of the common one
// in libgate/webui.
package web

import (
	"net/http"

	"github.com/fromix-de/libgate/dnsptr"
	"github.com/fromix-de/libgate/events"
	core "github.com/fromix-de/libgate/store"
	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/patchgate/internal/config"
	"github.com/fromix-de/patchgate/internal/ingest"
	"github.com/fromix-de/patchgate/internal/policy"
	"github.com/fromix-de/patchgate/internal/settings"
	"github.com/fromix-de/patchgate/internal/store"
	"github.com/fromix-de/patchgate/internal/tlscert"
)

// Deps are the services used by the web interface.
type Deps struct {
	// Core holds the services of the common web interface.
	Core webui.Deps
	// Live has the current settings.
	Live         *settings.Live
	Certificates *tlscert.Client
	// TLS decides whether TLS inspection is in effect.
	TLS     *tlscert.Gate
	Store   *store.Store
	Applier *policy.Applier
	Broker  *events.Broker[[]ingest.View]
	PTR     *dnsptr.Worker
}

// Server handles the HTTP requests of patchGate.
type Server struct {
	*webui.Server
	live    *settings.Live
	certs   *tlscert.Client
	tls     *tlscert.Gate
	store   *store.Store
	applier *policy.Applier
	broker  *events.Broker[[]ingest.View]
	ptr     *dnsptr.Worker
}

// NewServer creates the server.
func NewServer(deps Deps) *Server {
	return &Server{
		Server:  webui.NewServer(deps.Core),
		live:    deps.Live,
		certs:   deps.Certificates,
		tls:     deps.TLS,
		store:   deps.Store,
		applier: deps.Applier,
		broker:  deps.Broker,
		ptr:     deps.PTR,
	}
}

// conf returns the configuration with the current settings.
func (s *Server) conf() config.Config {
	return s.live.Config()
}

// Handler returns the complete HTTP handler with all security middleware.
func (s *Server) Handler() (http.Handler, error) {
	return s.Server.Handler(webui.Extension{Routes: s.routes, Tabs: s.settingsTabs(), SystemValues: s.systemValues, Tiles: s.settingsTiles, NavBadges: s.navBadges, Setup: s.setup(), Networks: s.networks(), Documentation: s.documentation, FieldLabels: fieldLabels, Timeline: s.store.Q().Timeline})
}

func (s *Server) routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /{$}", s.handleOverview)
	mux.HandleFunc("GET /stats", s.handleStats)
	mux.Handle("POST /rules/{id}/extend", webui.Require(core.RightApprove, webui.WithID(s.handleExtendRule)))

	mux.HandleFunc("GET /log", s.handleLog)
	mux.HandleFunc("GET /events", s.handleEvents)
	mux.HandleFunc("GET /approve/{id}", webui.WithID(s.handleApproveForm))
	mux.Handle("POST /approve/{id}", webui.Require(core.RightApprove, webui.WithID(s.handleApprove)))
	mux.HandleFunc("GET /log/open", s.handleOpen)
	mux.HandleFunc("GET /ignored", s.handleIgnored)
	mux.Handle("POST /ignored/{id}/delete", webui.Require(core.RightApprove, webui.WithID(s.handleDeleteIgnored)))
	mux.Handle("POST /log/open/{id}/dismiss", webui.Require(core.RightApprove, webui.WithID(s.handleDismiss)))

	mux.HandleFunc("GET /rules", s.handleRules)
	mux.Handle("POST /rules", webui.Require(core.RightRules, s.handleCreateRule))
	mux.Handle("POST /rules/{id}/delete", webui.Require(core.RightRules, webui.WithID(s.handleDeleteRule)))
	mux.Handle("POST /assignments/{id}/delete", webui.Require(core.RightRules, webui.WithID(s.handleDeleteAssignment)))

	mux.HandleFunc("GET /clients", s.handleClients)
	mux.Handle("POST /clients", webui.Require(core.RightApprove, s.handleCreateClient))
	mux.HandleFunc("GET /clients/{id}", webui.WithID(s.handleClient))
	mux.Handle("POST /clients/{id}", webui.Require(core.RightApprove, webui.WithID(s.handleUpdateClient)))
	mux.Handle("POST /clients/{id}/delete", webui.Require(core.RightApprove, webui.WithID(s.handleDeleteClient)))
	mux.Handle("POST /clients/{id}/ptr", webui.Require(core.RightApprove, webui.WithID(s.handleClientResolve)))
	mux.Handle("POST /clients/{id}/groups", webui.Require(core.RightApprove, webui.WithID(s.handleClientGroups)))
	mux.Handle("POST /clients/{id}/presets", webui.Require(core.RightRules, webui.WithID(s.handleClientPresets)))
	mux.Handle("POST /clients/bulk", webui.Require(core.RightApprove, s.handleBulkMembers))
	mux.Handle("POST /groups/bulk", webui.Require(core.RightRules, s.handleBulkPresets))
	mux.Handle("POST /clients/{id}/groups/add", webui.Require(core.RightApprove, webui.WithID(s.handleClientAddGroup)))
	mux.Handle("POST /clients/{id}/presets/toggle", webui.Require(core.RightRules, webui.WithID(s.handleClientTogglePreset)))

	mux.HandleFunc("GET /groups", s.handleGroups)
	mux.Handle("POST /groups", webui.Require(core.RightRules, s.handleCreateGroup))
	mux.HandleFunc("GET /groups/{id}", webui.WithID(s.handleGroup))
	mux.Handle("POST /groups/{id}", webui.Require(core.RightRules, webui.WithID(s.handleUpdateGroup)))
	mux.Handle("POST /groups/{id}/delete", webui.Require(core.RightRules, webui.WithID(s.handleDeleteGroup)))
	mux.Handle("POST /groups/{id}/members", webui.Require(core.RightApprove, webui.WithID(s.handleAddMember)))
	mux.Handle("POST /groups/{id}/members/{client}/delete", webui.Require(core.RightApprove, webui.WithID(s.handleRemoveMember)))
	mux.Handle("POST /groups/{id}/presets", webui.Require(core.RightRules, webui.WithID(s.handleGroupPresets)))
	mux.Handle("POST /groups/{id}/presets/toggle", webui.Require(core.RightRules, webui.WithID(s.handleGroupTogglePreset)))

	mux.HandleFunc("GET /presets", s.handlePresets)
	mux.Handle("POST /presets", webui.Require(core.RightRules, s.handleCreatePreset))
	mux.HandleFunc("GET /presets/export", s.handleExportPresets)
	mux.Handle("POST /presets/import", webui.Require(core.RightRules, s.handleImportPresets))
	mux.HandleFunc("GET /presets/{id}", webui.WithID(s.handlePreset))
	mux.Handle("POST /presets/{id}", webui.Require(core.RightRules, webui.WithID(s.handleUpdatePreset)))
	mux.Handle("POST /presets/{id}/delete", webui.Require(core.RightRules, webui.WithID(s.handleDeletePreset)))
	mux.Handle("POST /presets/{id}/rules", webui.Require(core.RightRules, webui.WithID(s.handleAddPresetRule)))
	mux.Handle("POST /presets/{id}/rules/{rule}/delete", webui.Require(core.RightRules, webui.WithID(s.handleDeletePresetRule)))
	mux.Handle("POST /presets/{id}/assign", webui.Require(core.RightRules, webui.WithID(s.handleAssignPreset)))

	mux.Handle("POST /settings/certificate/{action}", webui.Require(core.RightRules, s.handleCertificate))
	mux.Handle("GET /settings/certificate/csr", webui.Require(core.RightRules, s.handleDownloadCSR))
	mux.HandleFunc("GET /tls/ca.pem", s.handleDownloadCA)
	mux.HandleFunc("GET /tls/ca.crt", s.handleDownloadCA)

	mux.Handle("POST "+portsPath, webui.Require(core.RightRules, s.Draftable(s.handlePort)))
	mux.Handle("POST "+tlsExceptionsPath, webui.Require(core.RightRules, s.Draftable(s.handleTLSException)))
	mux.Handle("POST /settings/tls/listen", webui.Require(core.RightRules, s.Draftable(s.handleProxyListen)))
	mux.Handle("POST /settings/tls/enable", webui.Require(core.RightRules, s.Draftable(s.handleTLSEnable)))
	mux.Handle("POST /clients/{id}/tls", webui.Require(core.RightRules, webui.WithID(s.handleClientTLSMode)))
	mux.Handle("POST /groups/{id}/tls", webui.Require(core.RightRules, webui.WithID(s.handleGroupTLS)))
	mux.Handle("POST /presets/{id}/tls", webui.Require(core.RightRules, webui.WithID(s.handlePresetTLSMode)))
}
