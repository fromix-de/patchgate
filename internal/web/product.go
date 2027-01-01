package web

import (
	"embed"
	"errors"
	"html/template"

	core "github.com/fromix-de/libgate/store"
	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/patchgate/internal/anomaly"
	"github.com/fromix-de/patchgate/internal/config"
	"github.com/fromix-de/patchgate/internal/report"
	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/settings"
	"github.com/fromix-de/patchgate/internal/squidconf"
	"github.com/fromix-de/patchgate/internal/store"
	"github.com/fromix-de/patchgate/internal/tlscert"
)

//go:embed templates/*.html static
var files embed.FS

var (
	// errTLSCertificate: TLS inspection cannot be switched on without a
	// usable certificate of the selected mode.
	errTLSCertificate = errors.New("no usable certificate for TLS inspection")
	errProxyListen    = errors.New("invalid proxy port")
)

// Product describes patchGate to the common web interface. tlsActive
// reports whether TLS inspection is in effect; it can change at runtime.
func Product(tlsActive func() bool) webui.Product {
	return webui.Product{
		Info: config.Product,
		Branding: webui.Branding{Logo: "logo.png", Width: 827, Height: 306, Mark: 250, Favicon: "favicon.png", FaviconType: "image/png",
			ThemeCookie: "sg_theme"},
		Files:        files,
		Funcs:        templateFuncs(tlsActive),
		Navigation:   navigation,
		Searches:     []webui.JumpSearch{{Path: "/log?show=all", LabelKey: "jump.search_log"}, {Path: "/rules", LabelKey: "jump.search_rules"}},
		SettingsTabs: []string{webui.TabApprovals, webui.TabDisplay, webui.TabWeb, webui.TabDirectory, webui.TabAnomalies, webui.TabNotifications, "ports", "tls", "parent", "errorpage", webui.TabBackup, webui.TabRetention, webui.TabFile},
		TabPlaces: map[string]webui.SettingsPlace{
			"parent":    {Group: webui.SettingsGroupNetwork, Rank: 30},
			"ports":     {Group: webui.SettingsGroupSecurity, Rank: 5},
			"tls":       {Group: webui.SettingsGroupSecurity, Rank: 10},
			"errorpage": {Group: webui.SettingsGroupWork, Rank: 30},
		},
		Local:           []string{"/log/open/", "/settings/tls/listen"},
		Uploads:         []string{"/presets/import", "/settings/certificate/install"},
		AutoCreateHosts: true,
		Indicators:      anomaly.Keys,
		NotifyEvents:    settings.NotifyEvents,
		ReportColors:    report.Palette,
		ErrorKeys:       errorKeys,
	}
}

// navigation is the side menu.
var navigation = []webui.NavSection{
	webui.NavStart,
	{LabelKey: "nav.section.access", Items: []webui.NavItem{
		{Path: "/clients", LabelKey: "nav.clients"},
		{Path: "/networks", LabelKey: "networks.title"},
		{Path: "/groups", LabelKey: "nav.groups"},
		{Path: "/presets", LabelKey: "nav.presets"},
	}},
	{LabelKey: "nav.section.evaluation", Items: []webui.NavItem{
		{Path: "/stats", LabelKey: "nav.stats"},
		{Path: "/rules", LabelKey: "nav.rules"},
		{Path: "/audit", LabelKey: "nav.audit", Right: core.RightAudit},
	}},
	webui.NavSystem,
}

// errorKeys are the message keys of the errors of patchGate.
var errorKeys = []webui.ErrorKey{
	{Err: tlscert.ErrListen, Key: "proxy_listen_unusable"}, // before squid_reload, which wraps it
	{Err: rule.ErrUnknownKind, Key: "invalid_input"},
	{Err: rule.ErrInvalidOverride, Key: "invalid_port"},
	{Err: rule.ErrInvalidTLSBump, Key: "invalid_tls_bump"},
	{Err: store.ErrInvalidTarget, Key: "invalid_input"},
	{Err: store.ErrInvalidIgnore, Key: "invalid_ignore"},
	{Err: store.ErrInvalidTLSMode, Key: "invalid_input"},
	{Err: squidconf.ErrParse, Key: "squid_parse"},
	{Err: squidconf.ErrReconfigure, Key: "squid_reload"},
	{Err: squidconf.ErrUnsafeValue, Key: "squid_parse"},
	{Err: errImport, Key: "invalid_import"},
	{Err: errPort, Key: "port_range"},
	{Err: errTLSCertificate, Key: "tls_certificate"},
	{Err: errProxyListen, Key: "proxy_listen"},
}

var (
	errImport = errors.New("not an export of the lists")
	errPort   = errors.New("invalid port")
)

// fieldLabels name the settings of patchGate in messages.
var fieldLabels = map[string]string{"squid.error_page.language": "errorpage.language"}

// templateFuncs are the template functions of patchGate.
func templateFuncs(tlsActive func() bool) template.FuncMap {
	return template.FuncMap{
		"tlsactive": tlsActive,
		// protocols lists the port protocols for override fields.
		"protocols": func() []string { return rule.Protocols },
		"certtable": certTable,
		"certctx": func(page webui.Page, view certModeView) certContext {
			return certContext{Page: page, View: view}
		},
		"rowctx": func(page webui.Page, row logRow) rowContext {
			return rowContext{Page: page, Row: row}
		},
		"explain": explainEntry,
	}
}
