package notify

import (
	"strings"
	"testing"
	"time"

	coresettings "github.com/fromix-de/libgate/settings"
	core "github.com/fromix-de/libgate/store"
	"github.com/fromix-de/patchgate/internal/anomaly"
	"github.com/fromix-de/patchgate/internal/locales"
	"github.com/fromix-de/patchgate/internal/settings"
	"github.com/fromix-de/patchgate/internal/store"
)

func TestEventKeysMatchTheirSources(t *testing.T) {
	sources := []string{coresettings.EventNewHosts, anomaly.BlockSpike, anomaly.FanOut, anomaly.IPTargets, anomaly.UnusualHour,
		anomaly.DeniedPorts, anomaly.SilentHosts, store.EventCertExpiry, store.EventSquidConfig, store.EventSquidRestart, store.EventFirewall,
		store.EventTLSInactive, store.EventCertHelper, core.EventBackup, core.EventUpdate, core.EventSystem, core.EventLogHost, store.EventPair}
	if strings.Join(sources, ",") != strings.Join(settings.NotifyEvents, ",") {
		t.Errorf("settings.NotifyEvents = %v, sources = %v", settings.NotifyEvents, sources)
	}
}

// TestDescriptions checks the texts of an indicator and of every system
// event in the language of the e-mail.
func TestDescriptions(t *testing.T) {
	catalog, err := locales.Load("", "de")
	if err != nil {
		t.Fatal(err)
	}
	translator := catalog.Translator("de")
	findings, _ := Source{}.Example(time.Now())
	if got := (Source{}).DescribeHost(translator, findings[0].Key, findings[0].Host); got != "148 Blockierungen in 24 Std., sonst Ø 12 pro Tag" {
		t.Errorf("host = %q", got)
	}
	formatTime := func(t time.Time) string { return t.Format(time.DateOnly) }
	for event, want := range map[core.SystemEvent]string{
		{Kind: store.EventSquidConfig, Detail: "x"}:                      "Squid hat die Konfiguration abgelehnt",
		{Kind: store.EventCertHelper, Detail: "timeout"}:                 "Zertifikats-Helfer antwortet nicht (timeout)",
		{Kind: store.EventTLSInactive, Detail: store.TLSInactiveAddress}: translator.T("notify.tls_reason." + store.TLSInactiveAddress),
		{Kind: store.EventCertExpiry, Detail: "2026-12-24T10:00:00Z"}:    "2026-12-24",
		{Kind: core.EventUpdate, Detail: "patchgate 1.3.0, syspatch 2"}:  "Aktualisierungen verfügbar (patchgate 1.3.0, syspatch 2)",
	} {
		if got := (Source{}).DescribeEvent(translator, event, formatTime); !strings.Contains(got, want) {
			t.Errorf("%s = %q, want %q", event.Kind, got, want)
		}
	}
}
