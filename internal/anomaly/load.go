package anomaly

import (
	"context"
	"strings"
	"time"

	"github.com/fromix-de/patchgate/internal/i18n"
	"github.com/fromix-de/patchgate/internal/settings"
	"github.com/fromix-de/patchgate/internal/store"
)

// Load reads the input of the indicators from q and computes them for the
// window that ends at now.
func Load(ctx context.Context, q store.Queries, cfg settings.Anomalies, now time.Time, location *time.Location,
	clients []store.Client, members map[int64][]int64, ignored []store.Ignored) ([]Indicator, error) {
	windowStart := now.Add(-Window)
	since := windowStart.AddDate(0, 0, -BaselineDays(cfg))
	input := Input{Now: now, Location: location, Clients: clients, Members: members, Ignored: ignored}
	var err error
	if input.Ports, err = q.ListPorts(ctx); err != nil {
		return nil, err
	}
	if input.DeniedHosts, err = q.HostHours(ctx, since, true); err != nil {
		return nil, err
	}
	if input.RecentHosts, err = q.HostHours(ctx, windowStart, false); err != nil {
		return nil, err
	}
	if input.ClientHours, err = q.ClientHours(ctx, since); err != nil {
		return nil, err
	}
	if input.DeniedConnects, err = q.DeniedConnects(ctx, windowStart); err != nil {
		return nil, err
	}
	return Compute(input, cfg), nil
}

// Describe explains why a host was flagged by the indicator key.
func Describe(translator i18n.Translator, key string, detail []string) string {
	first := ""
	if len(detail) > 0 {
		first = detail[0]
	}
	rest := ""
	if len(detail) > 1 {
		rest = strings.Join(detail[1:], ", ")
	}
	message := "anomaly." + key + ".host"
	switch key {
	case BlockSpike:
		// The average is stored with a decimal point; show it with the
		// separator of the language.
		return translator.T(message, first, strings.Replace(rest, ".", translator.T("number.decimal"), 1))
	case IPTargets, DeniedPorts:
		return translator.T(message, first, rest)
	case UnusualHour:
		return translator.T(message, strings.Join(detail, ", "))
	}
	return translator.T(message, first)
}
