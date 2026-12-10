package web

import (
	"net"
	"net/http"
	"net/netip"

	"github.com/fromix-de/patchgate/internal/config"
	"github.com/fromix-de/patchgate/internal/settings"
)

// moveWebInterface saves the general settings with a new address of the
// web interface. The new address is opened before the settings are
// written, so that a port in use leaves everything unchanged. Afterwards
// the browser follows to the new address.
func (s *Server) moveWebInterface(w http.ResponseWriter, r *http.Request, values settings.Values) {
	if err := values.Validate(s.live.Base(), s.catalog.Languages()); err != nil {
		s.settingsError(w, r, "web", values, err.Error())
		return
	}
	previous := s.live.Values().Web.Listen
	if s.listener != nil {
		if err := s.listener.Rebind(values.Web.Listen); err != nil {
			s.settingsError(w, r, "web", values, s.renderer.translator(r).T("settings.web_listen_failed", err.Error()))
			return
		}
	}
	if !s.saveSettings(w, r, "web", values) {
		if s.listener != nil {
			if err := s.listener.Rebind(previous); err != nil {
				s.logger.Error("web interface could not return to its previous address", "address", previous, "error", err)
			}
		}
		return
	}
	origin, reachable := webInterfaceOrigin(r, values.Web.Listen, s.cfg.HTTP.TLS)
	if reachable {
		redirect(w, r, origin+"/settings?tab=web", "web_moved")
		return
	}
	data := s.settingsPage("web", values)
	data.Notice = s.renderer.translator(r).T("settings.web_local_only", origin)
	s.renderSettings(w, r, http.StatusOK, data)
}

// webInterfaceOrigin is the origin under which the browser of r reaches
// the web interface at listen. A port alone or an unspecified address keeps
// the host name of the request. It reports false when the address is a
// loopback address and the request did not come from this system.
func webInterfaceOrigin(r *http.Request, listen string, useTLS bool) (string, bool) {
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	host, port, err := net.SplitHostPort(config.ListenAddress(listen))
	if err != nil {
		return "", false
	}
	address, err := netip.ParseAddr(host)
	if host == "" || (err == nil && address.IsUnspecified()) {
		host = requestHostname(r)
	}
	origin := scheme + "://" + net.JoinHostPort(host, port)
	if err == nil && address.IsLoopback() && !fromLoopback(r) {
		return origin, false
	}
	return origin, true
}

func requestHostname(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.Host); err == nil {
		return host
	}
	return r.Host
}

// fromLoopback reports whether the direct peer of r is this system.
func fromLoopback(r *http.Request) bool {
	addrPort, err := netip.ParseAddrPort(r.RemoteAddr)
	return err == nil && addrPort.Addr().Unmap().IsLoopback()
}
