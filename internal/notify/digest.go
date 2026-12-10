// Package notify sends the daily summary of new hosts, anomalies and system
// events by e-mail.
package notify

import (
	"context"
	"time"

	"github.com/fromix-de/patchgate/internal/anomaly"
	"github.com/fromix-de/patchgate/internal/settings"
	"github.com/fromix-de/patchgate/internal/store"
)

// EventNewHosts is the notification event for hosts seen for the first
// time.
const EventNewHosts = "new_hosts"

// Finding is a host flagged by one anomaly indicator.
type Finding struct {
	Key  string
	Host anomaly.Host
}

// Digest holds the selected events of one period.
type Digest struct {
	Start, End time.Time
	NewHosts   []store.Client
	Anomalies  []Finding
	System     []store.SystemEvent
}

// Count returns the number of events.
func (d Digest) Count() int {
	return len(d.NewHosts) + len(d.Anomalies) + len(d.System)
}

// Collect gathers the events selected in values for the period [start,
// end). The anomaly indicators look at the 24 hours before end.
func Collect(ctx context.Context, q store.Queries, values settings.Values, location *time.Location,
	start, end time.Time) (Digest, error) {
	digest := Digest{Start: start, End: end}
	selected := values.Notify.Selected
	clients, err := q.ListClients(ctx)
	if err != nil {
		return digest, err
	}
	if selected(EventNewHosts) {
		for _, client := range clients {
			if !client.CreatedAt.Before(start) && client.CreatedAt.Before(end) {
				digest.NewHosts = append(digest.NewHosts, client)
			}
		}
	}
	members, err := q.Memberships(ctx)
	if err != nil {
		return digest, err
	}
	ignored, err := q.ListIgnored(ctx)
	if err != nil {
		return digest, err
	}
	indicators, err := anomaly.Load(ctx, q, values.Anomalies, end, location, clients, members, ignored)
	if err != nil {
		return digest, err
	}
	// Acknowledged, muted and excluded hosts are not reported.
	reactions, err := q.ListAnomalyReactions(ctx, end)
	if err != nil {
		return digest, err
	}
	indicators, _ = anomaly.Apply(indicators, reactions, end)
	for _, indicator := range indicators {
		if !selected(indicator.Key) {
			continue
		}
		for _, host := range indicator.Hosts {
			digest.Anomalies = append(digest.Anomalies, Finding{Key: indicator.Key, Host: host})
		}
	}
	events, err := q.SystemEvents(ctx, start, end)
	if err != nil {
		return digest, err
	}
	for _, event := range events {
		if selected(event.Kind) {
			digest.System = append(digest.System, event)
		}
	}
	return digest, nil
}
