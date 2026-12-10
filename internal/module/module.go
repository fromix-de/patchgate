// Package module defines the extension points of patchGate.
//
// Modules are compiled into the binary. A module package registers a
// factory in its init function; the product build selects modules by
// importing their packages (see cmd/patchgate/modules.go). At runtime a
// module only becomes active when it is enabled in the configuration and
// its feature is allowed by the entitlement checker.
//
// Besides the mandatory Module interface a module may implement any of the
// optional hook interfaces in this file.
package module

import (
	"context"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"

	"github.com/fromix-de/patchgate/internal/entitlement"
	"github.com/fromix-de/patchgate/internal/sandbox"
	"github.com/fromix-de/patchgate/internal/store"
)

// Module is implemented by every module.
type Module interface {
	// Name returns the module's unique identifier ([a-z][a-z0-9_]*).
	Name() string
	// Init configures the module. It runs before the sandbox is applied.
	Init(env Env) error
}

// Factory creates a new, uninitialised module instance.
type Factory func() Module

// Env gives a module access to the core services.
type Env struct {
	Logger       *slog.Logger
	Store        *store.Store
	Entitlements entitlement.Checker
	Pages        PageRenderer
	decode       func(target any) error
}

// DecodeSettings decodes the module's "settings" block from the
// configuration into target. Unknown keys are rejected.
func (e Env) DecodeSettings(target any) error {
	return e.decode(target)
}

// PageRenderer renders module content inside the standard page layout.
type PageRenderer interface {
	RenderPage(w http.ResponseWriter, r *http.Request, titleKey string, content *template.Template, data any)
}

// DirectiveProvider contributes single-line Squid directives, for example
// icap_service and adaptation_access for virus scanning. Values must be
// validated by the module.
type DirectiveProvider interface {
	SquidDirectives(ctx context.Context) ([]string, error)
}

// LogObserver receives every batch of stored access log entries. It is
// called synchronously and must return quickly.
type LogObserver interface {
	ObserveLog(ctx context.Context, entries []store.LogEntry)
}

// Runner is a background task that runs until ctx is cancelled.
type Runner interface {
	Run(ctx context.Context) error
}

// Route is an HTTP endpoint below /modules/<name>/.
type Route struct {
	Method      string // GET or POST
	Path        string // relative path, e.g. "" or "status"
	Handler     http.Handler
	AdminOnly   bool
	NavLabelKey string // translation key; non-empty adds a navigation entry
}

// RouteProvider adds pages to the web interface. Requests are authenticated,
// CSRF-protected and role-checked before they reach the handler.
type RouteProvider interface {
	Routes() []Route
}

// TranslationProvider supplies translation files named <language>.json.
type TranslationProvider interface {
	Translations() fs.FS
}

// SandboxPathProvider declares additional paths the module needs after the
// process has been sandboxed.
type SandboxPathProvider interface {
	SandboxPaths() []sandbox.Path
}
