package web

import (
	"bytes"
	"embed"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fromix-de/patchgate/internal/config"
	"github.com/fromix-de/patchgate/internal/i18n"
	"github.com/fromix-de/patchgate/internal/policy"
	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/settings"
	"github.com/fromix-de/patchgate/internal/store"
)

//go:embed templates/*.html
var templateFiles embed.FS

//go:embed static
var staticFiles embed.FS

var flashKeyPattern = regexp.MustCompile(`^[a-z_]{1,40}$`)

// NavItem is one entry of the main navigation.
type NavItem struct {
	Path     string
	LabelKey string
	Active   bool
	// Also marks the entry active on other paths (e.g. /tls/ports).
	Also []string
}

// NavSection is a titled block of the side menu. The first section has no
// title.
type NavSection struct {
	LabelKey string
	Items    []NavItem
}

// Flash is a one-time message shown after a redirect.
type Flash struct {
	Error bool
	Text  string
}

// Page is the data passed to every template.
type Page struct {
	TitleKey  string
	L         i18n.Translator
	User      store.User
	CSRF      string
	Product   config.Product
	HasLogo   bool
	Nav       []NavSection
	Theme     string // "", "light" or "dark"
	Status    policy.Status
	Flash     *Flash
	Languages []string
	Path      string
	Data      any
	Content   template.HTML // pre-rendered, auto-escaped module content
	TLS       bool          // TLS inspection is enabled
	Protocols []string      // port protocols for override fields
	Version   string        // version of the running program
}

// Renderer executes templates inside the common layout.
type Renderer struct {
	pages     map[string]*template.Template
	catalog   *i18n.Catalog
	csrf      *CSRF
	live      *settings.Live
	hasLogo   bool
	tlsActive func() bool
	version   string
	status    func() policy.Status
	logger    *slog.Logger
	navMu     sync.RWMutex
	moduleNav []NavItem
}

// RendererSettings configures a Renderer.
type RendererSettings struct {
	// Live supplies product name, footer, default language and time zone,
	// which can change at runtime.
	Live    *settings.Live
	HasLogo bool
	// TLSActive reports whether TLS inspection is in effect; it can change
	// at runtime.
	TLSActive func() bool
	// Version is the version of the running program.
	Version string
}

// coreNav is the side menu. Modules get a section of their own.
var coreNav = []NavSection{
	{Items: []NavItem{
		{Path: "/", LabelKey: "nav.overview"},
		{Path: "/log", LabelKey: "nav.log", Also: []string{"/approve", "/ignored"}},
	}},
	{LabelKey: "nav.section.access", Items: []NavItem{
		{Path: "/clients", LabelKey: "nav.clients"},
		{Path: "/groups", LabelKey: "nav.groups"},
		{Path: "/presets", LabelKey: "nav.presets"},
	}},
	{LabelKey: "nav.section.policy", Items: []NavItem{
		{Path: "/ports", LabelKey: "nav.ports", Also: []string{"/tls/ports"}},
		{Path: "/tls", LabelKey: "nav.tls"},
	}},
	{LabelKey: "nav.section.evaluation", Items: []NavItem{
		{Path: "/stats", LabelKey: "nav.stats"},
		{Path: "/rules", LabelKey: "nav.rules"},
		{Path: "/audit", LabelKey: "nav.audit"},
	}},
	{LabelKey: "nav.section.system", Items: []NavItem{
		{Path: "/users", LabelKey: "nav.users"},
		{Path: "/settings", LabelKey: "nav.settings"},
	}},
}

// themeCookie stores the colour scheme chosen in the side menu.
const themeCookie = "sg_theme"

// theme returns the validated colour scheme of the request: "light",
// "dark" or "" to follow the system setting.
func theme(req *http.Request) string {
	cookie, err := req.Cookie(themeCookie)
	if err != nil {
		return ""
	}
	switch cookie.Value {
	case "light", "dark":
		return cookie.Value
	}
	return ""
}

// NewRenderer parses all templates.
func NewRenderer(options RendererSettings, catalog *i18n.Catalog, csrf *CSRF, status func() policy.Status, logger *slog.Logger) (*Renderer, error) {
	renderer := &Renderer{
		pages:     map[string]*template.Template{},
		catalog:   catalog,
		csrf:      csrf,
		live:      options.Live,
		hasLogo:   options.HasLogo,
		tlsActive: options.TLSActive,
		version:   options.Version,
		status:    status,
		logger:    logger,
	}
	names, err := fs.Glob(templateFiles, "templates/page_*.html")
	if err != nil {
		return nil, fmt.Errorf("list templates: %w", err)
	}
	for _, name := range names {
		page, err := template.New("").Funcs(renderer.funcs()).ParseFS(templateFiles,
			"templates/layout.html", "templates/partials.html", name)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", name, err)
		}
		key := strings.TrimSuffix(strings.TrimPrefix(name, "templates/page_"), ".html")
		renderer.pages[key] = page
	}
	return renderer, nil
}

// AddModuleNav adds navigation entries of modules. It must be called before
// the server starts.
func (r *Renderer) AddModuleNav(items []NavItem) {
	r.navMu.Lock()
	defer r.navMu.Unlock()
	r.moduleNav = append(r.moduleNav, items...)
}

func (r *Renderer) funcs() template.FuncMap {
	return template.FuncMap{
		"datetime": func(t time.Time) string {
			if t.IsZero() {
				return ""
			}
			return t.In(r.location()).Format("2006-01-02 15:04:05")
		},
		// minute and clock split datetime for the live log: the minute
		// heads a group of rows, the clock time stands in the row.
		"minute":   func(t time.Time) string { return t.In(r.location()).Format("2006-01-02 15:04") },
		"clock":    func(t time.Time) string { return t.In(r.location()).Format("15:04:05") },
		"duration": formatDuration,
		"hostwrap": hostWithBreaks,
		"count":    formatCount,
		"percent":  formatPercent,
		"svgnum": func(value float64) string {
			return strconv.FormatFloat(value, 'f', 2, 64)
		},
		"certctx": func(page Page, view certModeView) certContext {
			return certContext{Page: page, View: view}
		},
		"listctx": func(page Page, list topList) listContext {
			return listContext{Page: page, List: list}
		},
		"rowctx": func(page Page, row logRow) rowContext {
			return rowContext{Page: page, Row: row}
		},
		"anomalyctx": func(page Page, host anomalyHost) anomalyContext {
			return anomalyContext{Page: page, Host: host}
		},
		"reactionlist": func(page Page, reactions []store.AnomalyReaction, withHost bool, returnTo string) reactionList {
			return reactionList{Page: page, Reactions: reactions, WithHost: withHost, ReturnTo: returnTo}
		},
		"int64": func(n int) int64 { return int64(n) },
		// kilobytes rounds a file size up to whole kilobytes (1024 bytes).
		"kilobytes": func(size int64) int64 { return (size + 1023) / 1024 },
		"seriesctx": func(page Page, chart seriesChart, class, labelKey string) seriesContext {
			return seriesContext{Page: page, Chart: chart, Class: class, LabelKey: labelKey}
		},
		"contains": func(ids []int64, id int64) bool {
			for _, candidate := range ids {
				if candidate == id {
					return true
				}
			}
			return false
		},
	}
}

// hostWithBreaks escapes a host name and allows a line break before each
// dot, so that a long name wraps between its labels instead of inside one.
func hostWithBreaks(host string) template.HTML {
	labels := strings.Split(host, ".")
	for i, label := range labels {
		labels[i] = template.HTMLEscapeString(label)
	}
	return template.HTML(strings.Join(labels, "<wbr>."))
}

// formatDuration renders a TTL in whole days, hours or minutes.
func formatDuration(translator i18n.Translator, d time.Duration) string {
	switch {
	case d%(24*time.Hour) == 0:
		return translator.T("duration.days", int(d/(24*time.Hour)))
	case d%time.Hour == 0:
		return translator.T("duration.hours", int(d/time.Hour))
	default:
		return translator.T("duration.minutes", int(d/time.Minute))
	}
}

// userLanguage returns the language of the requesting user.
func (r *Renderer) userLanguage(req *http.Request) string {
	if language := currentUser(req).Language; language != "" {
		return language
	}
	return r.live.Config().UI.DefaultLanguage
}

// location returns the configured time zone.
func (r *Renderer) location() *time.Location {
	return r.live.Location()
}

// translator returns the translator for the requesting user.
func (r *Renderer) translator(req *http.Request) i18n.Translator {
	return r.catalog.Translator(r.userLanguage(req))
}

// page builds the common page data for a request.
func (r *Renderer) page(req *http.Request, titleKey string, data any) Page {
	user := currentUser(req)
	language := r.userLanguage(req)
	return Page{
		TitleKey:  titleKey,
		L:         r.catalog.Translator(language),
		User:      user,
		CSRF:      r.csrf.Token(user),
		Product:   r.live.Config().Product,
		HasLogo:   r.hasLogo,
		Nav:       r.nav(req.URL.Path, user),
		Theme:     theme(req),
		Status:    r.status(),
		Flash:     r.flash(req, language),
		Languages: r.catalog.Languages(),
		Path:      req.URL.Path,
		Data:      data,
		TLS:       r.tlsActive(),
		Protocols: rule.Protocols,
		Version:   r.version,
	}
}

func (r *Renderer) nav(current string, user store.User) []NavSection {
	r.navMu.RLock()
	defer r.navMu.RUnlock()
	sections := make([]NavSection, 0, len(coreNav)+1)
	for _, section := range coreNav {
		sections = append(sections, NavSection{LabelKey: section.LabelKey, Items: navItems(section.Items, current, user)})
	}
	if len(r.moduleNav) > 0 {
		sections = append(sections, NavSection{LabelKey: "nav.section.modules", Items: navItems(r.moduleNav, current, user)})
	}
	return sections
}

func navItems(items []NavItem, current string, user store.User) []NavItem {
	result := make([]NavItem, 0, len(items))
	for _, item := range items {
		if (item.Path == "/users" || item.Path == "/settings") && !user.IsAdmin() {
			continue
		}
		item.Active = pathWithin(current, item.Path)
		for _, also := range item.Also {
			if pathWithin(current, also) {
				item.Active = true
			}
		}
		if item.Path == "/tls" && pathWithin(current, "/tls/ports") {
			item.Active = false
		}
		result = append(result, item)
	}
	return result
}

func pathWithin(current, path string) bool {
	if path == "/" {
		return current == "/"
	}
	return current == path || strings.HasPrefix(current, path+"/")
}

// flash reads ?ok=<key> or ?err=<key>. Only keys of the catalog's flash
// namespace are shown; the value itself is never echoed.
func (r *Renderer) flash(req *http.Request, language string) *Flash {
	translator := r.catalog.Translator(language)
	for _, candidate := range []struct {
		param   string
		isError bool
	}{{"ok", false}, {"err", true}} {
		key := req.URL.Query().Get(candidate.param)
		if key == "" || !flashKeyPattern.MatchString(key) {
			continue
		}
		text := translator.T("flash." + key)
		if text == "flash."+key {
			text = translator.T("flash.unknown")
		}
		return &Flash{Error: candidate.isError, Text: text}
	}
	return nil
}

// render executes the named page template.
func (r *Renderer) render(w http.ResponseWriter, req *http.Request, status int, name, titleKey string, data any) {
	page, ok := r.pages[name]
	if !ok {
		r.logger.Error("unknown template", "name", name)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	r.execute(w, status, page, "layout", r.page(req, titleKey, data))
}

func (r *Renderer) execute(w http.ResponseWriter, status int, tmpl *template.Template, name string, data any) {
	var buffer bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buffer, name, data); err != nil {
		r.logger.Error("rendering template failed", "template", name, "error", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if _, err := buffer.WriteTo(w); err != nil {
		r.logger.Debug("writing response failed", "error", err)
	}
}

// RenderPage renders module content inside the layout. It implements
// module.PageRenderer.
func (r *Renderer) RenderPage(w http.ResponseWriter, req *http.Request, titleKey string, content *template.Template, data any) {
	page := r.page(req, titleKey, data)
	var buffer bytes.Buffer
	if err := content.Execute(&buffer, page); err != nil {
		r.logger.Error("rendering module content failed", "error", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	// The content was produced by html/template and is therefore escaped.
	page.Content = template.HTML(buffer.String())
	r.execute(w, http.StatusOK, r.pages["module"], "layout", page)
}

// renderRow renders one live log row for server-sent events: "logrow" for
// the log table, "blockrow" for the overview.
func (r *Renderer) renderRow(name string, page Page, row logRow) (string, error) {
	var buffer bytes.Buffer
	if err := r.pages["log"].ExecuteTemplate(&buffer, name, rowContext{Page: page, Row: row}); err != nil {
		return "", err
	}
	return buffer.String(), nil
}
