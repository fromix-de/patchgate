package web

import (
	"strings"

	"net/http"

	"github.com/fromix-de/libgate/module"
)

// settingsTiles summarises the settings of patchGate on the overview of the
// settings: TLS inspection and the anomaly indicators. Both read the
// values in memory and never call the certificate helper.
func (s *Server) settingsTiles(r *http.Request) []module.Tile {
	values := s.live.Values()
	state := s.tlsState()
	tls := module.Tile{Path: tlsSettingsPath, TitleKey: "settings.tab.tls"}
	switch {
	case !state.Enabled:
		tls.Status, tls.StatusKey = "off", "overview.off"
	case state.Active:
		tls.Status, tls.StatusKey = "ok", "tls.tile_active"
	default:
		tls.Status, tls.StatusKey = "warn", "tls.tile_waiting"
	}
	if state.Mode != "" {
		tls.Texts = append(tls.Texts, module.Text{Key: "tls.tile_mode", Args: []any{s.Renderer.Translator(r).T("cert.mode." + state.Mode)}})
	}
	if state.Listen != "" {
		tls.Lines = append(tls.Lines, strings.Fields(state.Listen)...)
	}
	a := values.Anomalies
	on := 0
	for _, enabled := range []bool{a.BlockSpike.Enabled, a.FanOut.Enabled, a.IPTargets.Enabled, a.UnusualHour.Enabled, a.DeniedPorts.Enabled, a.SilentHosts.Enabled} {
		if enabled {
			on++
		}
	}
	anomalies := module.Tile{Path: "/settings?tab=anomalies", TitleKey: "settings.tab.anomalies",
		Texts: []module.Text{{Key: "tls.tile_indicators", Args: []any{on, 6}}}}
	return []module.Tile{tls, s.parentTile(r), anomalies}
}
