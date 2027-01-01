// Package notify supplies the events of patchGate for the daily summary.
package notify

import (
	"context"
	"time"

	coreanomaly "github.com/fromix-de/libgate/anomaly"
	"github.com/fromix-de/libgate/i18n"
	"github.com/fromix-de/libgate/notify"
	core "github.com/fromix-de/libgate/store"
	"github.com/fromix-de/patchgate/internal/anomaly"
	"github.com/fromix-de/patchgate/internal/settings"
	"github.com/fromix-de/patchgate/internal/store"
)

// Source implements the source of the core's notification service.
type Source struct {
	Store *store.Store
	Live  *settings.Live
}

// Indicators evaluates the anomaly indicators for the window that ends at
// end.
func (s Source) Indicators(ctx context.Context, end time.Time) ([]coreanomaly.Indicator, error) {
	return anomaly.LoadAll(ctx, s.Store.Q(), s.Live.Values().Anomalies, end, s.Live.Location())
}

// DescribeHost explains why the indicator key flagged host.
func (Source) DescribeHost(t i18n.Translator, key string, host coreanomaly.Host) string {
	return anomaly.Describe(t, key, host.Detail)
}

// DescribeEvent returns the text of a system event.
func (Source) DescribeEvent(t i18n.Translator, event core.SystemEvent, formatTime func(time.Time) string) string {
	key := "notify.text." + event.Kind
	switch event.Kind {
	case store.EventTLSInactive:
		return t.T(key, t.T("notify.tls_reason."+event.Detail))
	case store.EventCertExpiry:
		notAfter, err := time.Parse(time.RFC3339, event.Detail)
		if err != nil {
			return t.T(key, event.Detail)
		}
		return t.T(key, formatTime(notAfter))
	}
	return t.T(key, event.Detail)
}

// Example returns one anomaly and one system event.
func (Source) Example(end time.Time) ([]notify.Finding, []core.SystemEvent) {
	return []notify.Finding{{Key: anomaly.BlockSpike, Host: coreanomaly.Host{Address: "192.0.2.23",
			Name: "srv-backup", Detail: []string{"148", "12"}}}},
		[]core.SystemEvent{{Kind: store.EventSquidConfig, Detail: "squid -k parse: FATAL: Bungled squid.conf line 12",
			FirstAt: end.Add(-9 * time.Hour), LastAt: end.Add(-8 * time.Hour), Count: 2}}
}
