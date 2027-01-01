package web

import (
	"errors"
	"net/http"
	"strings"

	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/patchgate/internal/config"
)

// The settings tab "errorpage": what the error pages of Squid say about the
// operator of the proxy.

func (s *Server) loadErrorPageTab(*http.Request) (any, error) {
	return s.live.Values().Proxy.ErrorPage, nil
}

func (s *Server) saveErrorPage(r *http.Request) (any, error) {
	page := config.ErrorPage{
		Organization: strings.TrimSpace(r.PostFormValue("errorpage_organization")),
		Contact:      strings.TrimSpace(r.PostFormValue("errorpage_contact")),
		Note:         strings.TrimSpace(strings.ReplaceAll(r.PostFormValue("errorpage_note"), "\r\n", "\n")),
		Language:     r.PostFormValue("errorpage_language"),
	}
	if page.Validate() != nil {
		return page, errors.New(s.Renderer.Translator(r).T("errorpage.err"))
	}
	values := s.live.Values()
	values.Proxy.ErrorPage = page
	if shown, err := webui.SaveSettings(s.Server, r, s.live, values); err != nil {
		return shown.Proxy.ErrorPage, err
	}
	if webui.Checking(r) {
		return page, nil
	}
	return page, s.applier.Sync(r.Context())
}
