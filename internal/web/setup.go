package web

import (
	"context"
	"net"
	"net/http"
	"slices"
	"strings"

	"github.com/fromix-de/libgate/module"
	"github.com/fromix-de/libgate/module/system"
	"github.com/fromix-de/libgate/webui"
)

// Steps of the commissioning until patchGate filters real traffic; the
// translation keys are setup.<step>.*. The firewall rule that keeps the
// clients from reaching the internet directly cannot be seen from here.
const (
	stepACL      = "acl"
	stepClients  = "clients"
	stepFirewall = "firewall"
	stepGroups   = "groups"
)

// defaultProxyPort is the port of the proxy when the setting names none.
const defaultProxyPort = "3128"

// setupData is the data of the template "setupstep".
type setupData struct {
	// Address is the proxy as clients enter it (host:port); empty when the
	// service address is unknown. Port is set in any case.
	Address    string
	Port       string
	AccessPath string
}

func (s *Server) setup() *webui.Setup {
	return &webui.Setup{Steps: s.setupSteps, Traffic: s.traffic, More: "/settings?tab=tls"}
}

// traffic reports whether any request has reached the proxy.
func (s *Server) traffic(ctx context.Context) (bool, error) {
	facts, err := s.store.Q().SetupFacts(ctx)
	return facts.Traffic(), err
}

// setupSteps determines the steps. status are the states of the settings,
// which name the access lists of the system.
func (s *Server) setupSteps(r *http.Request, status webui.StatusList) ([]webui.SetupStep, any, error) {
	facts, err := s.store.Q().SetupFacts(r.Context())
	if err != nil {
		return nil, nil, err
	}
	t := s.Renderer.Translator(r).T
	address, acl, readable := system.ProxyAccess(status.Tiles)
	data := setupData{AccessPath: system.AccessPath}
	data.Address, data.Port = proxyAddress(s.live.Values().Proxy.Listen, address)
	var steps []webui.SetupStep
	// Without gateOS the system module is missing; the access list of
	// the proxy is then outside patchGate and no step of the checklist.
	if slices.ContainsFunc(status.Tiles, func(tile module.Tile) bool { return tile.TitleKey == system.AccessTitleKey }) {
		state := t("setup.acl.unreadable")
		if readable {
			state = t("setup.acl.state", strings.Join(acl, ", "))
		}
		steps = append(steps, webui.SetupStep{ID: stepACL, Kind: webui.SetupAuto, Done: readable && len(acl) > 0, State: state})
	}
	clients := webui.SetupStep{ID: stepClients, Kind: webui.SetupAuto, Done: facts.Traffic(), Wait: true}
	if clients.Done {
		clients.State = t("setup.clients.state", facts.Clients)
	}
	groups := webui.SetupStep{ID: stepGroups, Kind: webui.SetupAuto, Done: facts.AssignedGroups > 0, Link: "/groups"}
	if groups.Done {
		groups.State = t("setup.groups.state", facts.AssignedGroups)
	}
	return append(steps, clients, webui.SetupStep{ID: stepFirewall, Kind: webui.SetupConfirm}, groups), data, nil
}

// proxyAddress returns the address that clients enter for the proxy:
// the host of the setting proxy.listen or, when it names only a port, the
// service address of the system. Of two addresses it is the first one.
func proxyAddress(listen, service string) (address, port string) {
	first, _, _ := strings.Cut(listen, " ")
	host, port, err := net.SplitHostPort(first)
	if err != nil {
		host, port = "", first
	}
	if port == "" {
		port = defaultProxyPort
	}
	if host == "" {
		host = service
	}
	if host == "" {
		return "", port
	}
	return net.JoinHostPort(host, port), port
}
