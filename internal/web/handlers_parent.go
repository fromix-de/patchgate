package web

import (
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	core "github.com/fromix-de/libgate/config"
	"github.com/fromix-de/libgate/module"
	coresettings "github.com/fromix-de/libgate/settings"
	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/patchgate/internal/config"
)

// parentSettingsPath is the settings tab of the parent proxy.
const parentSettingsPath = "/settings?tab=parent"

// parentFailureWindow is how far back the log is searched for requests
// that Squid could not pass on.
const parentFailureWindow = 15 * time.Minute

// parentTab is the data of the tab "parent". The password is never sent
// to the browser; HasPassword tells whether one is stored.
type parentTab struct {
	Address     string
	Port        string
	Username    string
	HasPassword bool
	Direct      string // one destination per line
}

// ByName reports whether the parent proxy is configured by host name: the
// packet filter then cannot be limited to its address.
func (t parentTab) ByName() bool {
	_, err := netip.ParseAddr(t.Address)
	return t.Address != "" && err != nil
}

func newParentTab(p config.ParentProxy) parentTab {
	tab := parentTab{Address: p.Address, Username: p.Username, HasPassword: p.Password != "",
		Direct: strings.Join(p.Direct, "\n")}
	if p.Enabled() {
		tab.Port = strconv.Itoa(p.Port)
	}
	return tab
}

func (s *Server) loadParentTab(*http.Request) (any, error) {
	return newParentTab(s.live.Values().Proxy.Parent), nil
}

// saveParent stores the parent proxy and applies the Squid configuration.
// An empty address switches it off. An empty password keeps the stored one
// as long as a user name is set; without a user name there is no login.
func (s *Server) saveParent(r *http.Request) (any, error) {
	tr := s.Renderer.Translator(r)
	values := s.live.Values()
	current := values.Proxy.Parent
	submitted := parentTab{Address: strings.TrimSpace(r.PostFormValue("parent_address")),
		Port: strings.TrimSpace(r.PostFormValue("parent_port")), Username: strings.TrimSpace(r.PostFormValue("parent_username")),
		Direct: r.PostFormValue("parent_direct"), HasPassword: current.Password != ""}
	parent, err := parseParent(submitted, r.PostFormValue("parent_password"), current)
	if err != nil {
		return submitted, errors.New(tr.T(parentErrorKey(err)))
	}
	values.Proxy.Parent = parent
	if ownAddress(parent, values.Proxy.Listen) {
		return submitted, errors.New(tr.T("parent.err_loop"))
	}
	if _, err := webui.SaveSettings(s.Server, r, s.live, values); err != nil {
		if coresettings.Outdated(err) {
			return newParentTab(s.live.Values().Proxy.Parent), err
		}
		return submitted, errors.New(tr.T("parent.error", err.Error()))
	}
	if webui.Checking(r) {
		return submitted, nil
	}
	if err := s.applier.Sync(r.Context()); err != nil {
		return newParentTab(parent), err
	}
	return newParentTab(parent), nil
}

// ownAddress reports whether the parent is the proxy itself, which would
// send every request in a circle.
func ownAddress(parent config.ParentProxy, listen string) bool {
	addresses, port, err := core.ParseListen(listen)
	if err != nil || parent.Port != port {
		return false
	}
	addr, err := netip.ParseAddr(parent.Address)
	return parent.Address == "localhost" || err == nil && (addr.IsLoopback() ||
		slices.ContainsFunc(addresses, func(a netip.AddrPort) bool { return a.Addr() == addr }))
}

// parentErrorKey returns the message key for an error of parseParent.
func parentErrorKey(err error) string {
	for _, e := range []struct {
		err error
		key string
	}{{config.ErrParentAddress, "parent.err_address"}, {config.ErrParentPort, "parent.err_port"},
		{config.ErrParentLogin, "parent.err_login"}, {config.ErrParentDirect, "parent.err_direct"},
		{config.ErrParentTooLarge, "parent.err_too_many"}, {config.ErrParentNoAddr, "parent.err_no_address"}} {
		if errors.Is(err, e.err) {
			return e.key
		}
	}
	return "parent.err_address"
}

// parseParent builds the parent proxy from the form.
func parseParent(form parentTab, password string, current config.ParentProxy) (config.ParentProxy, error) {
	direct := strings.FieldsFunc(form.Direct, func(r rune) bool { return r == '\n' || r == '\r' || r == ',' || r == ' ' || r == '\t' })
	if form.Address == "" {
		if form.Username != "" || form.Port != "" || len(direct) > 0 {
			return config.ParentProxy{}, config.ErrParentNoAddr
		}
		return config.ParentProxy{}, nil
	}
	p := config.ParentProxy{Address: strings.ToLower(form.Address), Port: config.DefaultParentPort,
		Username: form.Username, Password: password, Direct: direct}
	if form.Port != "" {
		port, err := strconv.Atoi(form.Port)
		if err != nil {
			return p, config.ErrParentPort
		}
		p.Port = port
	}
	switch {
	case p.Username == "":
		p.Password = ""
	case p.Password == "":
		p.Password = current.Password
	}
	return p, p.Validate()
}

// parentTile summarises the parent proxy on the overview of the settings
// and reports requests that Squid could not pass on recently.
func (s *Server) parentTile(r *http.Request) module.Tile {
	parent := s.live.Values().Proxy.Parent
	tile := module.Tile{Path: parentSettingsPath, TitleKey: "settings.tab.parent"}
	if !parent.Enabled() {
		tile.Status, tile.StatusKey = "off", "parent.tile_off"
		return tile
	}
	tile.Status, tile.StatusKey = "ok", "parent.tile_on"
	tile.Lines = append(tile.Lines, parent.Address+":"+strconv.Itoa(parent.Port))
	if len(parent.Direct) > 0 {
		tile.Texts = append(tile.Texts, module.Text{Key: "parent.tile_direct", Args: []any{len(parent.Direct)}})
	}
	at, failed, err := s.store.Q().ForwardFailure(r.Context(), s.Now().Add(-parentFailureWindow))
	if err != nil {
		s.Logger.Error("forward failure", "error", err)
	} else if failed {
		tile.Status, tile.StatusKey = "warn", "parent.tile_failing"
		tile.Texts = append(tile.Texts, module.Text{Key: "parent.tile_failing_since", Args: []any{at.Local().Format("15:04")}})
	}
	return tile
}
