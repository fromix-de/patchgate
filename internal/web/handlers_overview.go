package web

import (
	"context"
	"net/http"
	"sort"
	"time"

	"github.com/fromix-de/libgate/i18n"
	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/patchgate/internal/anomaly"
	"github.com/fromix-de/patchgate/internal/store"
	"github.com/fromix-de/patchgate/internal/tlscert"
)

// The overview is the start page: the state in one sentence, the requests
// of the day, the blocked destinations that wait for a decision, the
// findings of the anomaly detection and tiles for hosts, deadlines and the
// system whose details open below them. Everything else is on the
// statistics page.

const (
	// overviewItems is the length of each list on the overview.
	overviewItems = 5
	// certCacheAge is how long the overview reuses the certificate status.
	certCacheAge = time.Hour
)

// kpis are the key figures of the last 24 hours.
type kpis struct {
	Requests      int64
	Denied        int64
	DeniedPercent float64
	ActiveHosts   int
	Exceptions    int
	Ignored       int
	IgnoredHits   int64
}

// newHost is a host that is in no group yet.
type newHost struct {
	store.Client
}

// certWarning is set when the TLS certificate needs attention.
type certWarning struct {
	Missing   bool
	Expired   bool
	NoAddress bool // the proxy port has no address, as ssl-bump needs
	NotAfter  time.Time
	Days      int
}

type overviewPage struct {
	KPI kpis
	webui.StartPage
	NewHosts    []newHost
	NewHostsAll int
	Groups      []store.Group
	Undecided   []undecided
	OpenAll     int
	Expiring    []store.Rule
	TTLs        []webui.TTLChoice
	Cert        *certWarning
	// Flow is the throughput picture, nil without requests.
	Flow *flowPicture
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	start, ok := s.StartPage(w, r)
	if !ok {
		return
	}
	start.Drawer = "drawer-flow"
	translator := s.Renderer.Translator(r)
	data, err := s.loadOverview(r.Context(), translator, start)
	if err != nil {
		s.ServerError(w, r, err)
		return
	}
	notes := 0
	if data.Cert != nil {
		notes++
	}
	data.Sum(translator, data.NewHostsAll+data.OpenAll+len(data.Expiring), notes)
	s.Renderer.Render(w, r, http.StatusOK, "overview", "nav.overview", data)
}

func (s *Server) loadOverview(ctx context.Context, translator i18n.Translator, start webui.StartPage) (overviewPage, error) {
	q := s.store.Q()
	now := s.Now()
	data := overviewPage{StartPage: start, TTLs: s.TTLChoices()}
	clients, err := q.ListClients(ctx)
	if err != nil {
		return data, err
	}
	members, err := q.Memberships(ctx, now)
	if err != nil {
		return data, err
	}
	index, err := s.loadIgnoreIndex(ctx)
	if err != nil {
		return data, err
	}
	if err := s.loadKPIs(ctx, &data, clients, index, now); err != nil {
		return data, err
	}
	indicators, err := anomaly.Evaluate(ctx, q, s.live.Values().Anomalies, now, s.Renderer.Location(), clients, members, index.entries)
	if err != nil {
		return data, err
	}
	data.Watch = webui.NewWatch(translator, indicators, watchText)
	if data.Groups, err = q.ListGroups(ctx); err != nil {
		return data, err
	}
	for _, client := range clients {
		if len(members[client.ID]) == 0 {
			data.NewHostsAll++
			data.NewHosts = append(data.NewHosts, newHost{Client: client})
		}
	}
	sort.SliceStable(data.NewHosts, func(a, b int) bool {
		return data.NewHosts[a].CreatedAt.After(data.NewHosts[b].CreatedAt)
	})
	if len(data.NewHosts) > overviewItems {
		data.NewHosts = data.NewHosts[:overviewItems]
	}
	open, _, err := s.loadUndecided(ctx, "")
	if err != nil {
		return data, err
	}
	data.OpenAll = len(open)
	if len(open) > overviewItems {
		open = open[:overviewItems]
	}
	data.Undecided = open
	if data.Expiring, err = q.ExpiringRules(ctx, now, now.Add(expiringWithin)); err != nil {
		return data, err
	}
	data.Cert = s.certWarning(ctx, now)
	if data.Flow, err = s.loadFlow(ctx, clients, now); err != nil {
		return data, err
	}
	return data, nil
}

func (s *Server) loadKPIs(ctx context.Context, data *overviewPage, clients []store.Client, index ignoreIndex, now time.Time) error {
	q := s.store.Q()
	since := now.Add(-anomaly.Window)
	totals, err := q.Totals(ctx, since, now.Add(time.Hour))
	if err != nil {
		return err
	}
	data.KPI.Requests, data.KPI.Denied = totals.Requests, totals.Denied
	data.KPI.DeniedPercent = webui.Percent(totals.Denied, totals.Requests)
	for _, client := range clients {
		if !client.LastSeenAt.Before(since) {
			data.KPI.ActiveHosts++
		}
	}
	byClient, byGroup, err := q.RuleCountsByTarget(ctx, now)
	if err != nil {
		return err
	}
	for _, count := range byClient {
		data.KPI.Exceptions += count
	}
	for _, count := range byGroup {
		data.KPI.Exceptions += count
	}
	data.KPI.Ignored = len(index.entries)
	hits, err := q.IgnoredHits(ctx, index.entries, index.members, index.clients, since)
	if err != nil {
		return err
	}
	for _, count := range hits {
		data.KPI.IgnoredHits += count
	}
	return nil
}

// certWarning returns a warning when TLS inspection is switched on but
// cannot take effect, or when the certificate of the selected mode expires
// soon. Helper failures are logged and shown as a missing certificate.
func (s *Server) certWarning(ctx context.Context, now time.Time) *certWarning {
	if !s.tlsState().Enabled || s.certs == nil {
		return nil
	}
	if _, err := s.certs.CachedOrFetch(ctx, certCacheAge, now); err != nil {
		s.Logger.Warn("reading the certificate status failed", "error", err)
		return &certWarning{Missing: true}
	}
	state := s.tlsState()
	if !state.ListenOK {
		return &certWarning{NoAddress: true}
	}
	return warningFor(state.Cert, now, s.live.Values().Anomalies.Certificate.WarnDays)
}

func warningFor(status tlscert.ModeStatus, now time.Time, warnDays int) *certWarning {
	if !status.Usable() || status.Cert == nil {
		if status.Cert != nil && now.After(status.Cert.NotAfter) {
			return &certWarning{Expired: true, NotAfter: status.Cert.NotAfter}
		}
		return &certWarning{Missing: true}
	}
	if !status.ExpiresWithin(now, time.Duration(warnDays)*24*time.Hour) {
		return nil
	}
	days := int(status.Cert.NotAfter.Sub(now) / (24 * time.Hour))
	return &certWarning{NotAfter: status.Cert.NotAfter, Days: days}
}

// watchText describes the indicators. The named ones count blocked
// requests.
var watchText = webui.WatchText{
	Describe: anomaly.Describe,
	Blocks:   []string{anomaly.BlockSpike, anomaly.FanOut, anomaly.IPTargets, anomaly.DeniedPorts},
}
